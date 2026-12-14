package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// RolesClaim es el claim custom de Zitadel que trae los roles del Project.
// Su forma es anidada: {"<roleKey>": {"<orgId>": "<orgName>"}}.
//
// Hay que pedirlo como scope ademas de leerlo: si no va en el parametro
// `scope` de /authorize, el userinfo responde sin el y el usuario entra SIN
// rol. Ver Config.Scopes.
const RolesClaim = "urn:zitadel:iam:org:project:roles"

// Rutas del protocolo. Zitadel mezcla dos prefijos (/oauth/v2 y /oidc/v1) y no
// es un error de transcripcion: son asi en el servidor.
const (
	authorizePath  = "/oauth/v2/authorize"
	tokenPath      = "/oauth/v2/token"
	userInfoPath   = "/oidc/v1/userinfo"
	endSessionPath = "/oidc/v1/end_session"
)

const (
	// defaultTimeout: el mismo 15 s que ya usaban pos e inboxio.
	defaultTimeout = 15 * time.Second
	// assertionTTL: vida del client assertion. Corta a proposito — solo tiene
	// que sobrevivir el viaje hasta el endpoint de token.
	assertionTTL = 2 * time.Minute
	// maxBodySnippet: cuanto cuerpo de una respuesta fallida se guarda para el
	// log. Suficiente para reconocer un HTML de proxy, no tanto como para
	// llenar los logs.
	maxBodySnippet = 512
	// maxBodyRead: tope duro de lectura. Un servidor de identidad que responde
	// mas que esto en un token o un userinfo esta roto.
	maxBodyRead = 1 << 20
)

var (
	// ErrMissingSub: el userinfo respondio sin "sub". Sin sub no se sabe quien
	// entra, asi que es un fallo y no una identidad vacia.
	ErrMissingSub = errors.New("oidc: userinfo response missing sub")

	// ErrClientAssertion envuelve cualquier fallo al firmar el JWT con el que
	// la app se autentica. Importa distinguirlo: significa que NUESTRA
	// credencial fallo (llave vencida, revocada o corrupta), nunca que el
	// usuario se haya equivocado. El caller lo loguea fuerte y responde 503,
	// no 401. Hoy eso se distingue con strings.Contains sobre el mensaje.
	ErrClientAssertion = errors.New("oidc: client assertion signing failed")

	// ErrNoSigningKey: el Client se construyo sin llave (Config.Key y
	// Config.KeyPath vacios). Puede leer userinfo con un access token ajeno y
	// armar URLs, pero no puede hacer Exchange.
	ErrNoSigningKey = errors.New("oidc: client has no signing key")
)

// ProtocolError es cualquier respuesta de Zitadel que no se pudo usar: un
// estado no-OK, o un cuerpo que no es JSON. Step dice en que paso paso
// ("token", "userinfo") para que el log sirva de algo.
type ProtocolError struct {
	Step        string
	Status      int
	Code        string // campo "error" de OAuth, si vino
	Description string // "error_description", si vino
	Body        string // recortado; util cuando responde HTML un proxy
}

func (e *ProtocolError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "oidc: %s endpoint returned status %d", e.Step, e.Status)
	if e.Code != "" {
		fmt.Fprintf(&b, ": %s", e.Code)
	}
	if e.Description != "" {
		fmt.Fprintf(&b, " (%s)", e.Description)
	}
	if e.Code == "" && e.Description == "" && e.Body != "" {
		fmt.Fprintf(&b, ": %s", e.Body)
	}
	return b.String()
}

// AppKey es el JSON que Zitadel genera al crear una Application tipo API con
// Authentication Method "Private Key JWT".
//
// OJO: una Application trae "clientId". Un Service Account trae "userId" en su
// lugar — es el mismo fichero con otro campo de identidad, y confundirlos da
// un assertion que Zitadel rechaza sin explicar por que. Este paquete cubre
// solo el caso Application (el login de usuarios).
type AppKey struct {
	KeyID    string `json:"keyId"`
	Key      string `json:"key"`
	ClientID string `json:"clientId"`
}

// LoadAppKey lee el JSON de llave desde disco. La llave se MONTA en el
// contenedor, nunca se hornea en la imagen.
func LoadAppKey(path string) (AppKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return AppKey{}, fmt.Errorf("oidc: failed to read zitadel key file %s: %w", path, err)
	}
	var k AppKey
	if err := json.Unmarshal(raw, &k); err != nil {
		return AppKey{}, fmt.Errorf("oidc: failed to parse zitadel key file %s: %w", path, err)
	}
	if k.Key == "" {
		return AppKey{}, fmt.Errorf("oidc: zitadel key file %s has no \"key\" field", path)
	}
	if k.ClientID == "" {
		// El fichero de un Service Account trae "userId" y cae justo aqui.
		return AppKey{}, fmt.Errorf("oidc: zitadel key file %s has no \"clientId\" field (a service account key has \"userId\" instead)", path)
	}
	return k, nil
}

// RolePriority es la lista de Role Keys de UNA aplicacion, ordenada de MAYOR a
// menor privilegio.
//
// No hay una lista "del ecosistema" y por eso no vive en este modulo: inboxio
// usa root > business_admin > advisor, pos solo admin, y el panel de
// control-tower ni siquiera tiene jerarquia (pregunta "tiene alguno de estos").
// Cada app la declara al construir su Client.
type RolePriority []string

// Best devuelve el rol de mayor privilegio presente y el orgId que lo otorgo.
//
// Un rol que NO este en la lista no da permisos, aunque Zitadel lo mande: si
// alguien crea el rol "superusuario" en la consola, la app no debe tratarlo
// como admin. Ese comportamiento ya estaba fijado por prueba en pos.
func (p RolePriority) Best(roles map[string]string) (role string, orgID string, ok bool) {
	for _, candidate := range p {
		if org, found := roles[candidate]; found {
			return candidate, org, true
		}
	}
	return "", "", false
}

// Identity es lo que el callback del login necesita: quien es y, si aplica, a
// que Organization y con que rol de Zitadel.
type Identity struct {
	Sub   string
	Email string
	Name  string
	// Roles: roleKey -> orgID. Normalmente una sola entrada — Zitadel solo
	// incluye roles del Project al que pertenece esta Application.
	Roles map[string]string

	// priority es la lista con la que se construyo el Client que resolvio esta
	// identidad. Se guarda aqui para que BestRole siga teniendo la misma firma
	// que en pos e inboxio y los handlers no cambien al migrar.
	priority RolePriority
}

// BestRole resuelve contra la RolePriority del Client que creo esta Identity.
// Una Identity armada a mano (sin Client) no tiene lista y siempre devuelve
// ok=false: usa BestRoleFrom en ese caso.
func (i *Identity) BestRole() (role string, orgID string, ok bool) {
	return i.priority.Best(i.Roles)
}

// BestRoleFrom resuelve contra otra lista. Util en pruebas y para un caller
// que no construyo el Client.
func (i *Identity) BestRoleFrom(p RolePriority) (role string, orgID string, ok bool) {
	return p.Best(i.Roles)
}

// Config arma un Client.
//
// Se da Key o KeyPath, no los dos. Con los dos vacios el Client sirve para
// armar URLs y para leer userinfo con un access token ya obtenido, pero no
// puede firmar y por tanto no puede hacer Exchange (devuelve ErrNoSigningKey).
// Ese modo existe para poder probar el parseo del userinfo contra un servidor
// de pega sin generar una llave RSA.
type Config struct {
	// Issuer es la URL base de Zitadel (p. ej. https://id.example.com).
	// Se le quita la barra final, asi que da igual como venga de la config.
	Issuer string

	// KeyPath: ruta al JSON de llave de la Application.
	KeyPath string
	// Key: la misma llave ya cargada en memoria.
	Key *AppKey
	// ClientID solo hace falta cuando no hay llave. Si se dan llave y ClientID
	// y no coinciden, New devuelve error: callar esa diferencia significaria
	// firmar como una Application y pedir el login como otra.
	ClientID string

	// RedirectURI tiene que estar registrada EN LA CONSOLA de Zitadel para
	// esta Application. Si no lo esta, el login falla con
	// "invalid_request - The requested redirect_uri is missing in the client
	// configuration" y no es un fallo de codigo. Ver doc.go.
	RedirectURI string

	// RolePriority: la jerarquia de roles de esta app. Vacia significa que
	// BestRole nunca encontrara rol.
	RolePriority RolePriority

	// Scopes sobrescribe los de por defecto (openid, profile, email y
	// RolesClaim). Sin RolesClaim el usuario entra sin rol.
	Scopes []string

	// Timeout del cliente HTTP. Por defecto 15 s.
	Timeout time.Duration
	// HTTPClient gana sobre Timeout. Para pruebas (httptest.Server.Client) y
	// para apps que ya tienen un transporte instrumentado.
	HTTPClient *http.Client
}

// Client habla OIDC con Zitadel desde el servidor.
//
// Es seguro de usar desde varias goroutines: despues de New no se escribe
// ningun campo. Construyelo UNA vez; hoy pos e inboxio lo construyen en cada
// peticion, lo que lee el fichero de llave y parsea la RSA en cada login.
type Client struct {
	issuer      string
	clientID    string
	keyID       string
	privateKey  *rsa.PrivateKey
	redirectURI string
	scopes      []string
	priority    RolePriority
	http        *http.Client
}

// New valida la configuracion y construye el Client.
func New(cfg Config) (*Client, error) {
	issuer := strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	if issuer == "" {
		return nil, errors.New("oidc: Config.Issuer is required")
	}
	if cfg.Key != nil && cfg.KeyPath != "" {
		return nil, errors.New("oidc: Config.Key and Config.KeyPath are mutually exclusive")
	}

	c := &Client{
		issuer:      issuer,
		clientID:    cfg.ClientID,
		redirectURI: cfg.RedirectURI,
		priority:    slices.Clone(cfg.RolePriority),
	}

	key := cfg.Key
	if cfg.KeyPath != "" {
		loaded, err := LoadAppKey(cfg.KeyPath)
		if err != nil {
			return nil, err
		}
		key = &loaded
	}
	if key != nil {
		if cfg.ClientID != "" && cfg.ClientID != key.ClientID {
			return nil, fmt.Errorf("oidc: Config.ClientID (%s) does not match the clientId in the key (%s)", cfg.ClientID, key.ClientID)
		}
		privateKey, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(key.Key))
		if err != nil {
			return nil, fmt.Errorf("oidc: failed to parse rsa private key from zitadel key: %w", err)
		}
		c.clientID = key.ClientID
		c.keyID = key.KeyID
		c.privateKey = privateKey
	}

	if len(cfg.Scopes) > 0 {
		c.scopes = slices.Clone(cfg.Scopes)
	} else {
		c.scopes = []string{"openid", "profile", "email", RolesClaim}
	}

	switch {
	case cfg.HTTPClient != nil:
		c.http = cfg.HTTPClient
	case cfg.Timeout > 0:
		c.http = &http.Client{Timeout: cfg.Timeout}
	default:
		c.http = &http.Client{Timeout: defaultTimeout}
	}

	return c, nil
}

// Issuer devuelve la URL base de Zitadel, ya normalizada. Para logs.
func (c *Client) Issuer() string { return c.issuer }

// ClientID devuelve el client_id con el que esta app se presenta.
func (c *Client) ClientID() string { return c.clientID }

// AuthorizeURL arma la URL a la que se redirige al usuario para iniciar sesion.
func (c *Client) AuthorizeURL(state string) string {
	q := url.Values{
		"client_id":     {c.clientID},
		"redirect_uri":  {c.redirectURI},
		"response_type": {"code"},
		"scope":         {strings.Join(c.scopes, " ")},
		"state":         {state},
	}
	return c.issuer + authorizePath + "?" + q.Encode()
}

// EndSessionURL arma la URL del RP-initiated logout.
//
// Hay que redirigir el NAVEGADOR ahi: no es una llamada de servidor a
// servidor. Lo que hay que borrar es la cookie de sesion de Zitadel en el
// navegador del usuario, no nada que este backend tenga guardado. Sin esto,
// "cerrar sesion" borra el token local y el siguiente login entra sin pedir
// credenciales.
//
// Con client_id basta (no hace falta id_token_hint) siempre que
// postLogoutRedirectURI este registrada en la consola de Zitadel para esta
// Application. Ver https://zitadel.com/docs/guides/integrate/login/oidc/logout
func (c *Client) EndSessionURL(postLogoutRedirectURI string) string {
	q := url.Values{
		"client_id":                {c.clientID},
		"post_logout_redirect_uri": {postLogoutRedirectURI},
	}
	return c.issuer + endSessionPath + "?" + q.Encode()
}

// clientAssertion firma el JWT (RFC 7523) con el que esta app se autentica
// ante Zitadel — nunca un client_secret estatico.
//
// El kid va en la CABECERA del JWT, no en los claims: es como Zitadel sabe
// cual de las llaves de la Application tiene que usar para verificar.
func (c *Client) clientAssertion() (string, error) {
	if c.privateKey == nil {
		return "", fmt.Errorf("%w: %w", ErrClientAssertion, ErrNoSigningKey)
	}
	now := time.Now()
	claims := jwt.RegisteredClaims{
		Issuer:    c.clientID,
		Subject:   c.clientID,
		Audience:  jwt.ClaimStrings{c.issuer},
		ExpiresAt: jwt.NewNumericDate(now.Add(assertionTTL)),
		IssuedAt:  jwt.NewNumericDate(now),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = c.keyID
	signed, err := token.SignedString(c.privateKey)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrClientAssertion, err)
	}
	return signed, nil
}

// Exchange cambia el codigo de autorizacion por tokens y resuelve la identidad
// completa via el endpoint userinfo.
//
// Por que userinfo y no el id_token: el id_token de Zitadel es minimalista
// (practicamente solo el sub). El email, el nombre y los roles vienen en el
// userinfo. Leer solo el id_token deja a todo el mundo sin rol.
func (c *Client) Exchange(ctx context.Context, code string) (*Identity, error) {
	assertion, err := c.clientAssertion()
	if err != nil {
		return nil, err
	}

	form := url.Values{
		"grant_type":            {"authorization_code"},
		"code":                  {code},
		"redirect_uri":          {c.redirectURI},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.issuer+tokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("oidc: failed to build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyRead))
	if err != nil {
		return nil, fmt.Errorf("oidc: failed to read token response: %w", err)
	}

	var tr struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	decodeErr := json.Unmarshal(body, &tr)

	if decodeErr != nil {
		return nil, &ProtocolError{
			Step:        "token",
			Status:      resp.StatusCode,
			Code:        "invalid_response",
			Description: "response body is not valid JSON",
			Body:        snippet(body),
		}
	}
	if resp.StatusCode != http.StatusOK || tr.AccessToken == "" {
		return nil, &ProtocolError{
			Step:        "token",
			Status:      resp.StatusCode,
			Code:        tr.Error,
			Description: tr.ErrorDesc,
			Body:        snippet(body),
		}
	}

	return c.UserInfo(ctx, tr.AccessToken)
}

// UserInfo resuelve la identidad a partir de un access token ya obtenido.
//
// Esta exportada (en pos e inboxio era privada) para poder probar el parseo
// del claim de roles sin montar el flujo entero, y para los casos en que otro
// componente ya tiene el token.
func (c *Client) UserInfo(ctx context.Context, accessToken string) (*Identity, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.issuer+userInfoPath, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: failed to build userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: userinfo request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyRead))
	if err != nil {
		return nil, fmt.Errorf("oidc: failed to read userinfo response: %w", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, &ProtocolError{
			Step:        "userinfo",
			Status:      resp.StatusCode,
			Code:        "invalid_response",
			Description: "response body is not valid JSON",
			Body:        snippet(body),
		}
	}
	if resp.StatusCode != http.StatusOK {
		code, _ := raw["error"].(string)
		desc, _ := raw["error_description"].(string)
		return nil, &ProtocolError{
			Step:        "userinfo",
			Status:      resp.StatusCode,
			Code:        code,
			Description: desc,
			Body:        snippet(body),
		}
	}

	identity := &Identity{Roles: map[string]string{}, priority: c.priority}
	if sub, ok := raw["sub"].(string); ok {
		identity.Sub = sub
	}
	if email, ok := raw["email"].(string); ok {
		identity.Email = email
	}
	if name, ok := raw["name"].(string); ok {
		identity.Name = name
	}
	identity.Roles = parseRoles(raw)

	if identity.Sub == "" {
		return nil, ErrMissingSub
	}
	return identity, nil
}

// parseRoles lee el claim anidado de Zitadel y lo aplana a roleKey -> orgID.
//
// Nada de lo que venga aqui puede reventar: esto corre en el camino del login
// de todos los usuarios, y un panic deja a todo el mundo fuera. Cualquier
// forma inesperada (una cadena donde se esperaba un mapa, un mapa vacio) se
// ignora en silencio y el usuario acaba sin rol — que es el fallo seguro.
func parseRoles(raw map[string]any) map[string]string {
	roles := map[string]string{}
	claim, ok := raw[RolesClaim].(map[string]any)
	if !ok {
		return roles
	}
	for roleKey, orgs := range claim {
		orgMap, ok := orgs.(map[string]any)
		if !ok || len(orgMap) == 0 {
			continue
		}
		// Normalmente hay un solo orgId por rol. Cuando hay varios se coge el
		// menor alfabeticamente en vez del primero que devuelva el mapa:
		// recorrer un mapa de Go da un orden ALEATORIO, asi que la version
		// anterior podia devolver un orgId distinto en cada login con la misma
		// respuesta de Zitadel. Con un solo orgId el resultado es identico.
		ids := make([]string, 0, len(orgMap))
		for orgID := range orgMap {
			ids = append(ids, orgID)
		}
		slices.Sort(ids)
		roles[roleKey] = ids[0]
	}
	return roles
}

// NewState genera el nonce del parametro state (defensa CSRF del flujo
// Authorization Code). El caller lo guarda en una cookie de corta duracion y
// lo compara con MatchesState contra el que vuelva en el callback.
func NewState() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("oidc: failed to generate state: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// MatchesState compara el state devuelto contra TODAS las cookies recibidas
// con ese nombre, no solo la primera.
//
// Por que todas: si queda una cookie sso_state de un despliegue anterior con
// otro Domain (p. ej. .example.net en vez de app.example.com), el
// navegador manda las dos y la API del framework devuelve la primera — que
// puede ser la vieja. El login fallaba con "state invalido" sin que el usuario
// pudiera hacer nada salvo borrar cookies a mano. Paso en produccion en pos el
// 20-nov-2026.
//
// Tambien prueba el valor desescapado, porque algunos frameworks guardan la
// cookie percent-encoded.
//
// Un state vacio NUNCA coincide, aunque la cookie tambien venga vacia.
//
// No se compara en tiempo constante a proposito: el state no es un secreto del
// servidor, es un valor que ese mismo navegador acaba de recibir.
func MatchesState(state string, cookieValues ...string) bool {
	if state == "" {
		return false
	}
	for _, value := range cookieValues {
		if value == state {
			return true
		}
		if unescaped, err := url.QueryUnescape(value); err == nil && unescaped == state {
			return true
		}
	}
	return false
}

// UnusablePasswordHash es lo que se guarda en la columna de contrasena de un
// usuario 100 % federado: la columna sigue siendo NOT NULL, pero nadie puede
// entrar con ella porque ninguna contrasena real genera este valor (es ruido
// aleatorio, nunca paso por bcrypt).
//
// El NOMBRE de la columna sigue siendo de cada app: PasswordHash en inboxio,
// Password en pos.
func UnusablePasswordHash() string {
	buf := make([]byte, 32)
	// rand.Read de crypto/rand no falla en la practica; si fallara, el valor
	// seguiria siendo inutilizable como contrasena, que es la invariante.
	_, _ = rand.Read(buf)
	return "sso:" + hex.EncodeToString(buf)
}

// snippet recorta el cuerpo de una respuesta fallida para que quepa en un log.
func snippet(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > maxBodySnippet {
		return s[:maxBodySnippet] + "...(truncated)"
	}
	return s
}
