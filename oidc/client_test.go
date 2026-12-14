package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// ── Por que estas pruebas ───────────────────────────────────────────────────
//
// Este paquete es el camino del login de todos los usuarios de pos y de
// inboxio. De aqui sale QUIEN entra y CON QUE ROL: un error leyendo el claim
// de roles deja a un admin sin permisos, o peor, le da permisos a quien no los
// tiene.
//
// Las pruebas viven DENTRO del paquete porque hace falta llegar a
// clientAssertion, que no se exporta. Todo lo demas se prueba por la API
// publica, que es como lo van a usar las apps.
//
// Origen: portadas de pos/pos-backend/internal/sso/userinfo_test.go (el unico
// test del cliente OIDC que existia en todo el ecosistema) y de
// pos/pos-backend/internal/auth/handler/sso_state_test.go. Mientras estas no
// pasen en verde, no se toca ninguna app.

// listas reales de las dos apps que consumen el modulo
var (
	rolesDePos     = RolePriority{"admin"}
	rolesDeInboxio = RolePriority{"root", "business_admin", "advisor"}
)

// clienteContra apunta un Client sin llave a un servidor de pega. Sin llave
// porque para leer userinfo no hace falta firmar nada: ese modo existe
// justamente para poder probar el parseo sin generar una RSA.
func clienteContra(t *testing.T, srv *httptest.Server, prioridad RolePriority) *Client {
	t.Helper()
	c, err := New(Config{
		Issuer:       srv.URL,
		HTTPClient:   srv.Client(),
		RolePriority: prioridad,
	})
	if err != nil {
		t.Fatalf("New devolvio error: %v", err)
	}
	return c
}

// zitadelDePega responde lo que se le diga en /oidc/v1/userinfo. Un cuerpo de
// tipo string se escribe tal cual, para poder devolver algo que no sea JSON.
func zitadelDePega(t *testing.T, estado int, cuerpo any, prioridad RolePriority) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, userInfoPath) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(estado)
		if s, ok := cuerpo.(string); ok {
			_, _ = w.Write([]byte(s))
			return
		}
		_ = json.NewEncoder(w).Encode(cuerpo)
	}))
	t.Cleanup(srv.Close)
	return clienteContra(t, srv, prioridad)
}

// llaveDePega genera una Application key como la que Zitadel entrega al crear
// una Application tipo API con Private Key JWT.
func llaveDePega(t *testing.T) (AppKey, *rsa.PublicKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("no se pudo generar la llave: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
	return AppKey{
		KeyID:    "999988887777666655",
		Key:      string(pemBytes),
		ClientID: "111122223333444455@demo-app",
	}, &priv.PublicKey
}

// ── 1. El claim de roles ────────────────────────────────────────────────────

func TestZitadelRoleClaimIsParsed(t *testing.T) {
	// Zitadel manda los roles anidados: rol -> { orgId: nombre }. De ahi salen
	// el rol Y el orgId con el que la app ata al usuario con su inquilino.
	casos := []struct {
		nombre    string
		userinfo  map[string]any
		esperados map[string]string
	}{
		{
			nombre: "un rol con su organizacion",
			userinfo: map[string]any{
				"sub": "1",
				RolesClaim: map[string]any{
					"admin": map[string]any{"org-123": "Don Mordisco"},
				},
			},
			esperados: map[string]string{"admin": "org-123"},
		},
		{
			nombre: "varios roles a la vez",
			userinfo: map[string]any{
				"sub": "1",
				RolesClaim: map[string]any{
					"business_admin": map[string]any{"org-a": "Negocio A"},
					"advisor":        map[string]any{"org-a": "Negocio A"},
				},
			},
			esperados: map[string]string{"business_admin": "org-a", "advisor": "org-a"},
		},
		{
			nombre:    "sin claim no se inventa ningun rol",
			userinfo:  map[string]any{"sub": "1", "email": "x@y.com"},
			esperados: map[string]string{},
		},
		// Las cuatro formas raras: Zitadel podria cambiar el claim, y un panic
		// aqui deja a TODO el mundo fuera.
		{
			nombre:    "el claim es una cadena",
			userinfo:  map[string]any{"sub": "1", RolesClaim: "no-soy-un-mapa"},
			esperados: map[string]string{},
		},
		{
			nombre:    "el claim es una lista",
			userinfo:  map[string]any{"sub": "1", RolesClaim: []any{"tampoco"}},
			esperados: map[string]string{},
		},
		{
			nombre:    "el valor del rol no es un mapa",
			userinfo:  map[string]any{"sub": "1", RolesClaim: map[string]any{"admin": "ni-yo"}},
			esperados: map[string]string{},
		},
		{
			nombre:    "el rol no trae ninguna organizacion",
			userinfo:  map[string]any{"sub": "1", RolesClaim: map[string]any{"admin": map[string]any{}}},
			esperados: map[string]string{},
		},
	}

	for _, caso := range casos {
		t.Run(caso.nombre, func(t *testing.T) {
			c := zitadelDePega(t, http.StatusOK, caso.userinfo, rolesDePos)

			id, err := c.UserInfo(context.Background(), "un-token")
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if id.Sub != "1" {
				t.Errorf("se perdio el sub: %q", id.Sub)
			}
			if len(id.Roles) != len(caso.esperados) {
				t.Fatalf("roles = %+v, se esperaba %+v", id.Roles, caso.esperados)
			}
			for rol, org := range caso.esperados {
				if id.Roles[rol] != org {
					t.Errorf("roles[%q] = %q, se esperaba %q", rol, id.Roles[rol], org)
				}
			}
		})
	}
}

func TestRoleWithSeveralOrgsIsDeterministic(t *testing.T) {
	// Recorrer un mapa de Go da orden aleatorio: la version anterior podia
	// devolver un orgId distinto en cada login con la MISMA respuesta de
	// Zitadel. Se repite para que el azar no deje pasar una regresion.
	for i := 0; i < 20; i++ {
		c := zitadelDePega(t, http.StatusOK, map[string]any{
			"sub": "1",
			RolesClaim: map[string]any{
				"admin": map[string]any{
					"org-zzz": "Z",
					"org-aaa": "A",
					"org-mmm": "M",
				},
			},
		}, rolesDePos)

		id, err := c.UserInfo(context.Background(), "t")
		if err != nil {
			t.Fatalf("error: %v", err)
		}
		if id.Roles["admin"] != "org-aaa" {
			t.Fatalf("intento %d: orgId = %q, se esperaba el menor (org-aaa)", i, id.Roles["admin"])
		}
	}
}

func TestUserInfoIsParsed(t *testing.T) {
	c := zitadelDePega(t, http.StatusOK, map[string]any{
		"sub":   "123456789",
		"email": "ana@donmordisco.com",
		"name":  "Ana Perez",
	}, rolesDePos)

	id, err := c.UserInfo(context.Background(), "un-token")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if id.Sub != "123456789" {
		t.Errorf("sub = %q", id.Sub)
	}
	if id.Email != "ana@donmordisco.com" {
		t.Errorf("email = %q", id.Email)
	}
	if id.Name != "Ana Perez" {
		t.Errorf("name = %q", id.Name)
	}
}

func TestAccessTokenIsSentInHeader(t *testing.T) {
	// Sin la credencial, Zitadel no sabe de quien se pregunta. Si se dejara de
	// mandar, el login fallaria para todos.
	var recibida string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recibida = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "1"})
	}))
	defer srv.Close()
	c := clienteContra(t, srv, rolesDePos)

	if _, err := c.UserInfo(context.Background(), "el-token-de-acceso"); err != nil {
		t.Fatalf("error: %v", err)
	}
	if recibida != "Bearer el-token-de-acceso" {
		t.Errorf("Authorization = %q", recibida)
	}
}

// ── 2. La precedencia de roles, con lista configurable ──────────────────────

func TestBestRoleHonoursPerAppPriority(t *testing.T) {
	// ESTA era la unica diferencia ejecutable entre el cliente de pos y el de
	// inboxio. Ahora es un parametro, asi que hay que probar las dos listas
	// reales y lo que pasa con una lista que no conoce el rol.
	casos := []struct {
		nombre       string
		prioridad    RolePriority
		roles        map[string]string
		esperadoRol  string
		esperadaOrg  string
		esperadoHayO bool
	}{
		{
			nombre:       "pos: admin entra",
			prioridad:    rolesDePos,
			roles:        map[string]string{"admin": "org-1"},
			esperadoRol:  "admin",
			esperadaOrg:  "org-1",
			esperadoHayO: true,
		},
		{
			nombre:       "inboxio: root gana a business_admin y a advisor",
			prioridad:    rolesDeInboxio,
			roles:        map[string]string{"advisor": "org-2", "business_admin": "org-2", "root": "org-9"},
			esperadoRol:  "root",
			esperadaOrg:  "org-9",
			esperadoHayO: true,
		},
		{
			nombre:       "inboxio: business_admin gana a advisor",
			prioridad:    rolesDeInboxio,
			roles:        map[string]string{"advisor": "org-2", "business_admin": "org-2"},
			esperadoRol:  "business_admin",
			esperadaOrg:  "org-2",
			esperadoHayO: true,
		},
		{
			nombre:       "inboxio: advisor solo, entra como advisor",
			prioridad:    rolesDeInboxio,
			roles:        map[string]string{"advisor": "org-2"},
			esperadoRol:  "advisor",
			esperadaOrg:  "org-2",
			esperadoHayO: true,
		},
		{
			// El rol de la otra app no sirve: pos no sabe que es business_admin.
			nombre:       "pos no acepta un rol de inboxio",
			prioridad:    rolesDePos,
			roles:        map[string]string{"business_admin": "org-2"},
			esperadoHayO: false,
		},
		{
			// Si alguien crea "superusuario" en la consola, no es admin.
			nombre:       "un rol que no reconocemos no da permisos",
			prioridad:    rolesDeInboxio,
			roles:        map[string]string{"superusuario": "org-9"},
			esperadoHayO: false,
		},
		{
			nombre:       "sin roles no hay rol",
			prioridad:    rolesDeInboxio,
			roles:        map[string]string{},
			esperadoHayO: false,
		},
		{
			// Una app que no configuro la lista no reparte permisos por error.
			nombre:       "lista vacia: nadie tiene rol",
			prioridad:    nil,
			roles:        map[string]string{"admin": "org-1", "root": "org-1"},
			esperadoHayO: false,
		},
	}

	for _, caso := range casos {
		t.Run(caso.nombre, func(t *testing.T) {
			rol, org, hay := caso.prioridad.Best(caso.roles)
			if hay != caso.esperadoHayO {
				t.Fatalf("ok = %v, se esperaba %v (rol=%q org=%q)", hay, caso.esperadoHayO, rol, org)
			}
			if rol != caso.esperadoRol || org != caso.esperadaOrg {
				t.Errorf("Best = (%q, %q), se esperaba (%q, %q)", rol, org, caso.esperadoRol, caso.esperadaOrg)
			}
		})
	}
}

func TestIdentityUsesClientRolePriority(t *testing.T) {
	// La misma respuesta de Zitadel da rol en inboxio y no da rol en pos. Es
	// exactamente lo que hacia la version duplicada, ahora con un parametro.
	userinfo := map[string]any{
		"sub": "1",
		RolesClaim: map[string]any{
			"business_admin": map[string]any{"org-7": "Negocio"},
		},
	}

	t.Run("inboxio lo reconoce", func(t *testing.T) {
		c := zitadelDePega(t, http.StatusOK, userinfo, rolesDeInboxio)
		id, err := c.UserInfo(context.Background(), "t")
		if err != nil {
			t.Fatalf("error: %v", err)
		}
		rol, org, ok := id.BestRole()
		if !ok || rol != "business_admin" || org != "org-7" {
			t.Errorf("BestRole = (%q, %q, %v)", rol, org, ok)
		}
	})

	t.Run("pos no lo reconoce", func(t *testing.T) {
		c := zitadelDePega(t, http.StatusOK, userinfo, rolesDePos)
		id, err := c.UserInfo(context.Background(), "t")
		if err != nil {
			t.Fatalf("error: %v", err)
		}
		if _, _, ok := id.BestRole(); ok {
			t.Error("pos acepto un rol que no es suyo")
		}
	})

	t.Run("BestRoleFrom permite consultar otra lista", func(t *testing.T) {
		c := zitadelDePega(t, http.StatusOK, userinfo, rolesDePos)
		id, err := c.UserInfo(context.Background(), "t")
		if err != nil {
			t.Fatalf("error: %v", err)
		}
		rol, _, ok := id.BestRoleFrom(rolesDeInboxio)
		if !ok || rol != "business_admin" {
			t.Errorf("BestRoleFrom = (%q, %v)", rol, ok)
		}
	})
}

// ── 3. Las URLs ─────────────────────────────────────────────────────────────

func TestAuthorizeURL(t *testing.T) {
	llave, _ := llaveDePega(t)
	c, err := New(Config{
		Issuer:       "https://id.example.com/", // con barra final a proposito
		Key:          &llave,
		RedirectURI:  "https://app.example.com/auth/sso/callback",
		RolePriority: rolesDePos,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	u, err := url.Parse(c.AuthorizeURL("e127d290fec794197e248e2a6a012807"))
	if err != nil {
		t.Fatalf("la URL no se puede parsear: %v", err)
	}

	// La barra final del issuer no puede duplicarse: //oauth/v2/authorize es
	// un 404 en Zitadel.
	if u.Path != authorizePath {
		t.Errorf("path = %q, se esperaba %q", u.Path, authorizePath)
	}
	if u.Host != "id.example.com" {
		t.Errorf("host = %q", u.Host)
	}

	q := u.Query()
	esperados := map[string]string{
		"client_id":     llave.ClientID,
		"redirect_uri":  "https://app.example.com/auth/sso/callback",
		"response_type": "code",
		"state":         "e127d290fec794197e248e2a6a012807",
	}
	for clave, valor := range esperados {
		if q.Get(clave) != valor {
			t.Errorf("%s = %q, se esperaba %q", clave, q.Get(clave), valor)
		}
	}

	// Sin el claim de roles en el scope, el usuario entra SIN rol y sin ningun
	// error visible. Es el fallo mas caro de este paquete.
	scopes := strings.Fields(q.Get("scope"))
	for _, obligatorio := range []string{"openid", "profile", "email", RolesClaim} {
		if !contiene(scopes, obligatorio) {
			t.Errorf("falta el scope %q en %q", obligatorio, q.Get("scope"))
		}
	}
}

func TestScopesCanBeOverridden(t *testing.T) {
	c, err := New(Config{
		Issuer:   "https://id.example.com",
		ClientID: "cliente@app",
		Scopes:   []string{"openid", RolesClaim},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u, _ := url.Parse(c.AuthorizeURL("s"))
	if got := u.Query().Get("scope"); got != "openid "+RolesClaim {
		t.Errorf("scope = %q", got)
	}
}

func TestEndSessionURL(t *testing.T) {
	// El logout es una redireccion del NAVEGADOR: lo que se borra es la cookie
	// de sesion de Zitadel. Con client_id basta, no hace falta id_token_hint.
	c, err := New(Config{
		Issuer:   "https://id.example.com",
		ClientID: "111122223333444455@demo-app",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	u, err := url.Parse(c.EndSessionURL("https://crm.example.com/login"))
	if err != nil {
		t.Fatalf("la URL no se puede parsear: %v", err)
	}
	if u.Path != endSessionPath {
		t.Errorf("path = %q, se esperaba %q", u.Path, endSessionPath)
	}
	q := u.Query()
	if q.Get("client_id") != "111122223333444455@demo-app" {
		t.Errorf("client_id = %q", q.Get("client_id"))
	}
	if q.Get("post_logout_redirect_uri") != "https://crm.example.com/login" {
		t.Errorf("post_logout_redirect_uri = %q", q.Get("post_logout_redirect_uri"))
	}
	if q.Get("id_token_hint") != "" {
		t.Error("no se manda id_token_hint: con client_id basta")
	}
}

// ── 4. El client assertion (Private Key JWT) ────────────────────────────────

func TestClientAssertionCarriesKidInHeader(t *testing.T) {
	// El kid va en la CABECERA, no en los claims: es como Zitadel elige con
	// que llave registrada verificar la firma.
	llave, publica := llaveDePega(t)
	c, err := New(Config{Issuer: "https://id.example.com", Key: &llave})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	assertion, err := c.clientAssertion()
	if err != nil {
		t.Fatalf("no se pudo firmar: %v", err)
	}

	token, err := jwt.Parse(assertion, func(*jwt.Token) (any, error) { return publica, nil },
		jwt.WithValidMethods([]string{"RS256"}))
	if err != nil {
		t.Fatalf("el assertion no verifica contra la publica: %v", err)
	}
	if kid, _ := token.Header["kid"].(string); kid != llave.KeyID {
		t.Errorf("kid = %q, se esperaba %q", kid, llave.KeyID)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatal("claims con forma inesperada")
	}
	if claims["iss"] != llave.ClientID || claims["sub"] != llave.ClientID {
		t.Errorf("iss/sub = %v/%v, se esperaba el clientId", claims["iss"], claims["sub"])
	}
	// El aud es el issuer de Zitadel, no el nuestro.
	aud, _ := claims["aud"].([]any)
	if len(aud) != 1 || aud[0] != "https://id.example.com" {
		t.Errorf("aud = %v", claims["aud"])
	}
}

func TestExchangeFailsWithoutKey(t *testing.T) {
	// Un Client sin llave sirve para leer userinfo, pero no puede firmar. El
	// error tiene que ser reconocible: es NUESTRA credencial la que falta, no
	// un fallo del usuario.
	c, err := New(Config{Issuer: "https://id.example.com"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = c.Exchange(context.Background(), "un-codigo")

	if !errors.Is(err, ErrClientAssertion) {
		t.Errorf("el error no envuelve ErrClientAssertion: %v", err)
	}
	if !errors.Is(err, ErrNoSigningKey) {
		t.Errorf("el error no envuelve ErrNoSigningKey: %v", err)
	}
}

// ── 5. El intercambio completo ──────────────────────────────────────────────

func TestExchangeSendsRequiredParamsAndResolvesIdentity(t *testing.T) {
	llave, publica := llaveDePega(t)
	var recibido url.Values

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			_ = r.ParseForm()
			recibido = r.PostForm
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-123"})
		case userInfoPath:
			if r.Header.Get("Authorization") != "Bearer at-123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":   "9",
				"email": "ana@donmordisco.com",
				RolesClaim: map[string]any{
					"admin": map[string]any{"org-123": "Don Mordisco"},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Config{
		Issuer:       srv.URL,
		Key:          &llave,
		RedirectURI:  "https://app.example.com/auth/sso/callback",
		RolePriority: rolesDePos,
		HTTPClient:   srv.Client(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	id, err := c.Exchange(context.Background(), "el-codigo")
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}

	if recibido.Get("grant_type") != "authorization_code" {
		t.Errorf("grant_type = %q", recibido.Get("grant_type"))
	}
	if recibido.Get("code") != "el-codigo" {
		t.Errorf("code = %q", recibido.Get("code"))
	}
	// El redirect_uri del intercambio tiene que ser EL MISMO que el del
	// authorize, o Zitadel rechaza el codigo.
	if recibido.Get("redirect_uri") != "https://app.example.com/auth/sso/callback" {
		t.Errorf("redirect_uri = %q", recibido.Get("redirect_uri"))
	}
	if recibido.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Errorf("client_assertion_type = %q", recibido.Get("client_assertion_type"))
	}
	if _, err := jwt.Parse(recibido.Get("client_assertion"),
		func(*jwt.Token) (any, error) { return publica, nil },
		jwt.WithValidMethods([]string{"RS256"})); err != nil {
		t.Errorf("el client_assertion enviado no verifica: %v", err)
	}
	if recibido.Get("client_secret") != "" {
		t.Error("no se manda client_secret: la autenticacion es Private Key JWT")
	}

	if id.Sub != "9" || id.Email != "ana@donmordisco.com" {
		t.Errorf("identidad = %+v", id)
	}
	rol, org, ok := id.BestRole()
	if !ok || rol != "admin" || org != "org-123" {
		t.Errorf("BestRole = (%q, %q, %v)", rol, org, ok)
	}
}

// ── 6. Los fallos ───────────────────────────────────────────────────────────

func TestIdentityRequiresSubject(t *testing.T) {
	// El sub es el identificador del usuario: sin el no se sabe quien entra,
	// asi que tiene que fallar en vez de devolver una identidad vacia.
	c := zitadelDePega(t, http.StatusOK, map[string]any{"email": "x@y.com"}, rolesDePos)

	_, err := c.UserInfo(context.Background(), "t")

	if !errors.Is(err, ErrMissingSub) {
		t.Errorf("se esperaba ErrMissingSub, llego: %v", err)
	}
}

func TestErrorStatusFails(t *testing.T) {
	// Un token caducado o revocado da 401. No puede pasar como login valido.
	c := zitadelDePega(t, http.StatusUnauthorized, map[string]any{"error": "invalid_token"}, rolesDePos)

	_, err := c.UserInfo(context.Background(), "t")

	var perr *ProtocolError
	if !errors.As(err, &perr) {
		t.Fatalf("se esperaba un ProtocolError, llego: %v", err)
	}
	if perr.Step != "userinfo" {
		t.Errorf("Step = %q: el log no diria en que paso fallo", perr.Step)
	}
	if perr.Status != http.StatusUnauthorized {
		t.Errorf("Status = %d", perr.Status)
	}
	if perr.Code != "invalid_token" {
		t.Errorf("Code = %q", perr.Code)
	}
}

func TestNonJSONResponseFails(t *testing.T) {
	// Si Zitadel esta caido, un proxy puede devolver HTML con estado 200. No
	// debe reventar ni pasar como valido, y el cuerpo tiene que llegar al log:
	// es lo unico que explica que paso.
	c := zitadelDePega(t, http.StatusOK, "<html>502 Bad Gateway</html>", rolesDePos)

	_, err := c.UserInfo(context.Background(), "t")

	var perr *ProtocolError
	if !errors.As(err, &perr) {
		t.Fatalf("se esperaba un ProtocolError, llego: %v", err)
	}
	if !strings.Contains(perr.Body, "502 Bad Gateway") {
		t.Errorf("el cuerpo no llego al error: %q", perr.Body)
	}
	if !strings.Contains(err.Error(), "userinfo") {
		t.Errorf("el mensaje no dice en que paso fallo: %v", err)
	}
}

func TestTokenEndpointFailureIsDistinguishableFromUserInfo(t *testing.T) {
	llave, _ := llaveDePega(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":             "invalid_grant",
			"error_description": "The code is invalid",
		})
	}))
	defer srv.Close()

	c, err := New(Config{Issuer: srv.URL, Key: &llave, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = c.Exchange(context.Background(), "codigo-ya-usado")

	var perr *ProtocolError
	if !errors.As(err, &perr) {
		t.Fatalf("se esperaba un ProtocolError, llego: %v", err)
	}
	if perr.Step != "token" {
		t.Errorf("Step = %q, se esperaba token", perr.Step)
	}
	if perr.Code != "invalid_grant" || perr.Description != "The code is invalid" {
		t.Errorf("error de OAuth perdido: %+v", perr)
	}
}

func TestUnreachableIssuerFails(t *testing.T) {
	// El caso real: la instancia de identidad apagada y id.example.com sin
	// responder.
	c, err := New(Config{Issuer: "http://127.0.0.1:1", HTTPClient: &http.Client{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = c.UserInfo(context.Background(), "t")

	if err == nil {
		t.Fatal("se devolvio una identidad sin poder hablar con Zitadel")
	}
	if !strings.Contains(err.Error(), "userinfo") {
		t.Errorf("el error no dice en que paso fallo: %v", err)
	}
}

// ── 7. La configuracion ─────────────────────────────────────────────────────

func TestInvalidConfigDoesNotBuildClient(t *testing.T) {
	llave, _ := llaveDePega(t)
	casos := []struct {
		nombre string
		cfg    Config
	}{
		{"sin issuer no hay nada que hacer", Config{ClientID: "x@y"}},
		{"llave y ruta de llave a la vez", Config{Issuer: "https://id", Key: &llave, KeyPath: "/tmp/no-importa.json"}},
		{
			// Firmar como una Application y pedir el login como otra es un
			// fallo que Zitadel reporta de forma incomprensible.
			"el ClientID no coincide con el de la llave",
			Config{Issuer: "https://id", Key: &llave, ClientID: "otro@app"},
		},
		{"la llave no es una RSA valida", Config{Issuer: "https://id", Key: &AppKey{Key: "no-soy-pem", ClientID: "x@y"}}},
		{"la ruta de la llave no existe", Config{Issuer: "https://id", KeyPath: "/tmp/esta-ruta-no-existe-nunca.json"}},
	}

	for _, caso := range casos {
		t.Run(caso.nombre, func(t *testing.T) {
			if _, err := New(caso.cfg); err == nil {
				t.Error("se construyo un cliente con una configuracion imposible")
			}
		})
	}
}

func TestServiceAccountKeyIsRejectedClearly(t *testing.T) {
	// Una Application trae clientId; un Service Account trae userId. Es el
	// mismo fichero con otro campo, y confundirlos da un assertion que Zitadel
	// rechaza sin explicar nada.
	ruta := t.TempDir() + "/sa.json"
	cuerpo := `{"type":"serviceaccount","keyId":"33","key":"-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----","userId":"298"}`
	if err := os.WriteFile(ruta, []byte(cuerpo), 0o600); err != nil {
		t.Fatalf("no se pudo escribir la llave de pega: %v", err)
	}

	_, err := LoadAppKey(ruta)

	if err == nil {
		t.Fatal("se acepto una llave de service account como si fuera de Application")
	}
	if !strings.Contains(err.Error(), "userId") {
		t.Errorf("el mensaje no explica el lio clientId/userId: %v", err)
	}
}

// ── 8. El state ─────────────────────────────────────────────────────────────

func TestNewStateProducesUsableNonce(t *testing.T) {
	a, err := NewState()
	if err != nil {
		t.Fatalf("error: %v", err)
	}
	b, _ := NewState()
	if len(a) != 32 {
		t.Errorf("longitud = %d, se esperaban 32 caracteres hex (16 bytes)", len(a))
	}
	if a == b {
		t.Error("dos states seguidos son iguales: no es aleatorio")
	}
}

func TestMatchesState(t *testing.T) {
	const state = "e127d290fec794197e248e2a6a012807"

	casos := []struct {
		nombre   string
		state    string
		cookies  []string
		esperado bool
	}{
		{"la cookie correcta coincide", state, []string{state}, true},
		{
			// El caso que dejo a Brando sin poder entrar (20-nov-2026): una
			// cookie de un despliegue anterior con otro Domain llega primero.
			"una cookie vieja antes de la buena no estorba",
			state, []string{"cookie-vieja-de-otro-dominio", state}, true,
		},
		{"la buena primero y la vieja despues tambien vale", state, []string{state, "vieja"}, true},
		{"sin ninguna cookie no coincide", state, nil, false},
		{"una cookie distinta se rechaza", state, []string{"otro-state"}, false},
		{"un state vacio nunca coincide", "", []string{""}, false},
		{"un state vacio no coincide ni con la cookie buena", "", []string{state}, false},
		{
			// Algunos frameworks guardan la cookie percent-encoded.
			"el valor escapado tambien coincide",
			"a b+c", []string{url.QueryEscape("a b+c")}, true,
		},
	}

	for _, caso := range casos {
		t.Run(caso.nombre, func(t *testing.T) {
			if got := MatchesState(caso.state, caso.cookies...); got != caso.esperado {
				t.Errorf("MatchesState(%q, %v) = %v, se esperaba %v", caso.state, caso.cookies, got, caso.esperado)
			}
		})
	}
}

// ── 9. La contrasena inutilizable ───────────────────────────────────────────

func TestUnusablePasswordHashIsNotUsable(t *testing.T) {
	a := UnusablePasswordHash()
	b := UnusablePasswordHash()

	if !strings.HasPrefix(a, "sso:") {
		t.Errorf("sin el prefijo sso: no se reconoce de donde salio: %q", a)
	}
	if a == b {
		t.Error("dos hashes seguidos son iguales: no es ruido aleatorio")
	}
	// Un hash de bcrypt empieza por $2a$/$2b$. Este valor no puede parecerse a
	// uno, o alguien podria intentar compararlo con una contrasena.
	if strings.HasPrefix(a, "$2") {
		t.Error("el valor parece un hash de bcrypt")
	}
}

// ── utilidades de prueba ────────────────────────────────────────────────────

func contiene(valores []string, buscado string) bool {
	for _, v := range valores {
		if v == buscado {
			return true
		}
	}
	return false
}
