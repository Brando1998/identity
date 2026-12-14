// Package oidc habla OIDC con Zitadel desde el servidor: el flujo
// Authorization Code lo maneja el backend (no el navegador) y la aplicacion se
// autentica con Private Key JWT (RFC 7523) en vez de un client_secret.
//
// Este fichero no tiene codigo. Es la razon de ser del modulo: la lista de
// cosas de Zitadel que ya se depuraron una vez en pos y otra vez en inboxio.
// Si vas a "optimizar" algo de este paquete, lee primero el punto que le
// corresponda.
//
// # Lo que este paquete resuelve
//
// 1. El id_token NO trae email, name ni roles. Es practicamente solo el sub.
// Todo lo demas vive en el endpoint userinfo, y por eso Exchange hace una
// segunda llamada en vez de decodificar el id_token. Si alguien "ahorra" esa
// llamada, todos los usuarios entran sin rol y sin correo.
//
// 2. Los roles vienen en un claim custom con forma anidada:
//
//	"urn:zitadel:iam:org:project:roles": {
//	    "business_admin": { "298...": "Mi Negocio" }
//	}
//
// Es rol -> {orgId: orgName}. La constante es RolesClaim. De ahi sale el orgId
// con el que la app ata al usuario con su inquilino, asi que no es solo una
// etiqueta de permisos.
//
// 3. El claim hay que PEDIRLO. No basta con leerlo: si RolesClaim no va en el
// parametro scope de la URL de authorize, el userinfo responde sin el. Por eso
// esta en los scopes por defecto de Config, y por eso sobrescribir
// Config.Scopes sin incluirlo deja entrar a la gente sin rol. El fallo no da
// ningun error: da un login correcto sin permisos.
//
// 4. Un rol que no conocemos no da permisos. RolePriority.Best solo mira los
// roles de la lista de la app. Si alguien crea "superusuario" en la consola de
// Zitadel, la app no lo trata como admin. La jerarquia de cada producto vive
// en su propia base de datos; a Zitadel solo sube la parte que decide el
// ingreso.
//
// 5. La lista de roles es de cada app, no del ecosistema. inboxio usa
// root > business_admin > advisor; pos solo admin; el panel de control-tower ni
// siquiera tiene jerarquia (pregunta "tiene alguno de estos"). Por eso
// RolePriority es un parametro de Config y no una constante aqui dentro: era
// LA unica diferencia ejecutable entre los dos clientes que este paquete
// unifica.
//
// 6. Un rol puede traer mas de un orgId. Es raro, pero recorrer un mapa de Go
// da orden aleatorio, asi que la version anterior podia devolver un orgId
// distinto en cada login con la misma respuesta de Zitadel. Aqui se coge el
// menor alfabeticamente. Con un solo orgId —el caso normal— el resultado es
// identico al de antes.
//
// 7. Nada de lo que venga en el claim puede reventar. Esto corre en el camino
// del login de TODOS los usuarios: un panic deja a todo el mundo fuera. Una
// forma inesperada (cadena donde se esperaba mapa, mapa vacio) se ignora y el
// usuario acaba sin rol, que es el fallo seguro. Hay prueba de las cuatro
// formas raras.
//
// 8. El JSON de llave de una Application trae "clientId"; el de un Service
// Account trae "userId". Es el mismo fichero con otro campo de identidad, y
// confundirlos da un assertion que Zitadel rechaza sin decir por que. Este
// paquete cubre solo el caso Application (el login de personas). LoadAppKey
// falla con un mensaje explicito si le das una llave de Service Account.
//
// 9. El kid va en la CABECERA del JWT, no en los claims. Es como Zitadel sabe
// cual de las llaves registradas de la Application tiene que usar para
// verificar la firma. El assertion es RS256 y vive 2 minutos: solo tiene que
// sobrevivir el viaje hasta el endpoint de token.
//
// 10. Que falle NUESTRA credencial no es un 401 del usuario. Si la llave esta
// vencida, revocada o corrupta, no entra NADIE, y el caller tiene que
// loguearlo fuerte y responder 503 en vez de "credenciales invalidas".
// Compruebalo con errors.Is(err, ErrClientAssertion); antes se distinguia
// buscando la subcadena "client assertion" en el mensaje de error.
//
// 11. El logout es una redireccion del NAVEGADOR, no una llamada de servidor a
// servidor. Lo que hay que borrar es la cookie de sesion de Zitadel en el
// navegador del usuario. Sin eso, "cerrar sesion" solo borra el token local y
// el siguiente login entra sin pedir credenciales. Ver EndSessionURL.
//
// 12. Puede haber varias cookies de state y hay que mirarlas todas. Una cookie
// sobrante de un despliegue anterior con otro Domain llega primero, la API del
// framework devuelve esa, y el login falla con "state invalido" sin que el
// usuario pueda hacer nada salvo borrar cookies a mano. Paso en produccion en
// pos el 20-nov-2026. Ver MatchesState.
//
// 13. Zitadel rechaza una respuesta que no es JSON de forma silenciosa si no
// se mira. Cuando el servidor de identidad esta caido, lo que llega es el HTML
// de un proxy con estado 200. ProtocolError guarda un recorte del cuerpo y el
// paso ("token" o "userinfo") para que el log diga en que momento se rompio.
//
// # Lo que este paquete NO puede resolver (pero te va a morder)
//
// 14. El redirect_uri se registra POR APLICACION en la consola de Zitadel. Si
// falta, el login falla con "invalid_request - The requested redirect_uri is
// missing in the client configuration" y NO es un fallo de codigo: no hay nada
// que arreglar en el backend. Lo mismo para la post_logout_redirect_uri del
// logout. Es deliberado que no se pueda automatizar con las llaves de servicio
// del servidor: cambiar la configuracion de un servidor de identidad es una
// accion humana.
//
// 15. Sin UserGrant, Zitadel autentica y luego corta el flujo OIDC en seco con
// "Errors.User.GrantRequired". El grant a nivel de Organization dice que roles
// PUEDE tener su gente; el UserGrant es el que se los da a la persona. Son dos
// cosas, y hacen falta las dos. Eso lo hace control-tower con su Service
// Account, no este paquete. Sintoma: el usuario mete su contrasena bien y
// vuelve con un error, en vez de no poder entrar.
//
// 16. El access token que emite Zitadel para estas Applications viene CIFRADO
// (JWE). No es un JWT firmado que se pueda decodificar y verificar contra el
// JWKS: hay que preguntarle a Zitadel por introspection (RFC 7662). Esa pieza
// vive hoy en control-tower (internal/auth) y todavia NO esta en este modulo.
// Si alguien la ve y la "optimiza" a una verificacion local, el panel deja de
// funcionar.
//
// 17. La cabecera x-zitadel-orgid es obligatoria en los endpoints de
// administracion que no llevan el Org en el cuerpo (AddUserGrant,
// CreateInviteCode, VerifyEmail). Sin ella, Zitadel crea el grant bajo el Org
// de quien llama y el claim de roles del usuario acaba apuntando al Org
// equivocado. Eso es la Management API, no este paquete: vive en el broker de
// control-tower y todavia NO esta en este modulo.
//
// 18. Zitadel no avisa cuando una llave esta por vencer. La fecha de
// expiracion se decide al crearla en la consola y nadie manda un correo. Hoy
// solo control-tower lo comprueba al arrancar; pos e inboxio no, y sus llaves
// vencen igual. Cuando vence, el sintoma es el del punto 10: no entra nadie.
//
// # Como se construye
//
//	client, err := oidc.New(oidc.Config{
//	    Issuer:       cfg.ZitadelIssuer,
//	    KeyPath:      cfg.ZitadelSSOKeyPath,
//	    RedirectURI:  cfg.AppBaseURL + "/auth/sso/callback",
//	    RolePriority: oidc.RolePriority{"admin"}, // la de ESTA app
//	})
//
// Construyelo UNA vez al arrancar y guardalo: el Client no se escribe despues
// de New y se puede usar desde varias goroutines. Hoy pos e inboxio lo
// construyen en CADA peticion, lo que lee el fichero de llave y parsea la RSA
// en cada login. Cambiarlo es una mejora, pero cambia el modo de fallo (hoy
// una llave ausente da 503 por peticion; construyendolo al arrancar, la app no
// arranca), asi que es una decision aparte y no parte de la migracion.
package oidc
