# identity — módulo Go compartido de identidad

`github.com/Brando1998/identity`

Un solo cliente OIDC contra Zitadel para todos los productos. Hoy ese cliente
está escrito **dos veces**: `inboxio/back/internal/sso/zitadel.go` y
`pos/pos-backend/internal/sso/zitedel.go` tienen **178 líneas de código
ejecutable cada uno** y **una sola diferencia real** — la lista de roles de
`BestRole`. Todo lo demás del diff son comentarios y la errata
«Zitedel»/«Zitadel», que además convive en los dos ficheros.

Este módulo es ese fichero, con la lista de roles como parámetro.

```
identity/
├── go.mod            # go 1.25 — ver "Empaquetado"
├── README.md         # este fichero
└── oidc/
    ├── client.go      # el cliente: AuthorizeURL, EndSessionURL, Exchange, UserInfo
    ├── doc.go         # los 18 gotchas de Zitadel, en español. LÉELO ANTES DE TOCAR NADA
    └── client_test.go # 22 pruebas, 31 subpruebas, 89 % de cobertura
```

Estado: **esqueleto verificado, nadie lo consume todavía**. `go vet ./...`
limpio y `go test ./...` en verde contra `golang-jwt/jwt/v5 v5.3.1`
(comprobado con el toolchain local 1.26.8 y el `go` directive en 1.25).

---

## 1. Qué hace y qué no hace

**Hace** (es protocolo OIDC, idéntico en todos los productos):

| Pieza | Para qué |
|---|---|
| `oidc.New(Config)` | construye el cliente: issuer, llave, `redirect_uri`, scopes, jerarquía de roles |
| `Client.AuthorizeURL(state)` | la URL a la que se manda al navegador para iniciar sesión |
| `Client.EndSessionURL(postLogout)` | el logout de verdad (el que borra la cookie de Zitadel) |
| `Client.Exchange(ctx, code)` | código → tokens → identidad (userinfo incluido) |
| `Client.UserInfo(ctx, token)` | identidad a partir de un access token ya obtenido |
| `RolePriority.Best(roles)` | el rol de mayor privilegio presente, y el `orgId` que lo otorgó |
| `NewState` / `MatchesState` | el `state` del flujo (defensa CSRF), mirando **todas** las cookies |
| `UnusablePasswordHash()` | el relleno de la columna de contraseña de un usuario 100 % federado |

**No hace** (es lógica de producto, y si sube el módulo se convierte en el
backend de las dos apps):

- resolver **quién entra** — `resolveSSOUser` de inboxio y `ResolveSSOUser` de
  pos comparten el nombre y nada más: `Unscoped()` para ver borrados, la
  separación `IsActivated`/`IsActive`, el camino de `root` sin negocio, los seis
  grupos por defecto de pos;
- aprovisionar usuarios, emitir el token de sesión (JWT contra PASETO), decidir
  los **valores** de los `role_keys`, bloquear por suscripción vencida;
- los textos en español al usuario y la forma de responder (JSON contra
  redirección al login).

**Todavía no está, pero va aquí** (del plan, sin escribir): `oidc/introspect`
(validar access tokens cifrados, hoy en control-tower), `oidc/mgmt` (Management
API con Service Account), `controltower` (el cliente del API interno, escrito
**tres** veces en pos), `gate` (la puerta de secreto compartido, escrita **tres**
veces y mal en una de ellas) y `person.SplitName` (escrito **cinco** veces).

---

## 2. Por qué no depende de gin, fiber ni gorm

**Lo consumen tres frameworks distintos.** No es purismo: es que cualquiera de
esas dependencias obliga a los demás a arrastrar un framework que no usan.

| Consumidor | Framework HTTP | ORM |
|---|---|---|
| inboxio (`back/`) | Fiber | GORM |
| control-tower (`server/`) | Fiber | — |
| pos (`pos-backend/`) | **Gin** | GORM |
| dian-service | **Gin** | — |

Si `identity` importara `fiber`, el binario de pos se llevaría Fiber entero y su
árbol de dependencias para usar un cliente HTTP. Y al revés con Gin en inboxio.
Peor aún: el día que un producto cambie de framework, el módulo compartido se
convierte en el motivo para no hacerlo.

Lo mismo con GORM: el módulo no sabe qué es un usuario de cada app, y no debe
saberlo. Devuelve una `Identity` y cada app decide a quién corresponde.

En la práctica: **solo stdlib y `golang-jwt/jwt/v5`**.

Consecuencia que hay que aceptar: cada app escribe su propio **adaptador** (leer
cookies, responder 401/503, redirigir). Son unas pocas líneas por app y son
justamente las líneas que *deben* ser distintas, porque los mensajes al usuario
y la forma de responder son del producto. Lo que no se duplica es la
**decisión**.

---

## 3. Cómo lo consume cada app

### 3.1 La idea: entrar por alias de tipo, no reescribiendo call sites

El primer paso **no cambia ni una línea** de los handlers. El paquete `sso` de
cada app se queda, vacío, como puente:

```go
// pos-backend/internal/sso/zitadel.go  (el fichero pasa a llamarse bien)
//
// Package sso adapta el módulo compartido a lo que pos ya llamaba. Los alias
// existen para que handlers y usecases no cambien en este paso: la
// equivalencia se demuestra antes de tocar nada más.
package sso

import "github.com/Brando1998/identity/oidc"

type Client = oidc.Client
type Identity = oidc.Identity

// posRoles: hoy pos solo tiene "admin" como Role Key en Zitadel. El resto de su
// jerarquía (manager, cashier, warehouse, hr, viewer) vive 100 % en la BD de pos.
var posRoles = oidc.RolePriority{"admin"}

func NewClient(issuer, keyPath, redirectURI string) (*Client, error) {
	return oidc.New(oidc.Config{
		Issuer:       issuer,
		KeyPath:      keyPath,
		RedirectURI:  redirectURI,
		RolePriority: posRoles,
	})
}

func NewState() (string, error)          { return oidc.NewState() }
func RandomUnusablePasswordHash() string { return oidc.UnusablePasswordHash() }
```

inboxio es el mismo puente con
`oidc.RolePriority{"root", "business_admin", "advisor"}`.

El único cambio obligado en un call site es que `Exchange` recibe ahora un
`context.Context`: una línea en `sso_handler.go` de pos y otra en `handlers/sso.go`
de inboxio.

### 3.2 La configuración que cambia por app

| | pos | inboxio | control-tower (panel) |
|---|---|---|---|
| `RolePriority` | `{"admin"}` | `{"root","business_admin","advisor"}` | **no usa `Best`**: pregunta «¿tiene alguno de estos?» (`super-admin`, `viewer`) |
| `RedirectURI` | `AppBaseURL + "/auth/sso/callback"` | `APIBaseURL + "/api/auth/sso/callback"` | — |
| TTL de la cookie de `state` | 900 s | 300 s | — |
| `Timeout` | 15 s (por defecto) | 15 s (por defecto) | 10 s en el `Verifier` |

Las tres primeras son `Config`. El TTL de la cookie **no** es del módulo: lo pone
quien escribe la cookie, que es la app.

### 3.3 Construirlo una vez, no en cada petición

```go
// main.go / wire-up, UNA vez
ssoClient, err := oidc.New(oidc.Config{...})
if err != nil { /* decide la app: fallar al arrancar o seguir sin SSO */ }
```

Hoy las dos apps llaman a `NewClient` **en cada petición** de `start`, `logout` y
`callback`, lo que lee el fichero de llave y parsea la RSA en cada login.
Arreglarlo es obvio, pero **cambia el modo de fallo**: hoy una llave ausente da
503 por petición y el resto del backend sigue respondiendo; construyéndolo al
arrancar, la app no arranca. Por eso es una decisión aparte con su propio commit,
y **no** forma parte de la migración (ver `migracion-sso.md`).

### 3.4 Lo que el módulo no puede arreglarte

El `redirect_uri` y el `post_logout_redirect_uri` **se registran por Application
en la consola de Zitadel**. Si falta, el login falla con:

```
invalid_request — The requested redirect_uri is missing in the client configuration
```

y **no es un fallo de código**: no hay nada que tocar en el backend. Para probar
en local hacen falta las URIs de `localhost` registradas en la app
correspondiente (consola → Projects → la app). No se puede automatizar con las
llaves de servicio del servidor, y es correcto que no se pueda.

---

## 4. Empaquetado: los dos bloqueantes

### 4.1 El `go` directive no puede pasar de `go 1.25`

| Módulo | `go` | imagen de build |
|---|---|---|
| inboxio | 1.26.0 | `golang:1.26-alpine` |
| control-tower | 1.26.8 | `golang:1.26-alpine` |
| **pos-backend** | **1.25** | **`golang:1.25-alpine`** |
| **dian-service** | **1.25** | **`golang:1.25-alpine`** |

Un módulo que declare `go 1.26` rompe el build de pos y de dian-service con
`go.mod requires go >= 1.26`. Por eso `go 1.25`, y por eso nada de sintaxis ni
de biblioteca estándar posterior. Está escrito como comentario dentro del
`go.mod` para que nadie lo suba «porque sí».

La dependencia no da problema: `golang-jwt/jwt/v5 v5.3.1` ya es **la misma
versión** en los tres módulos que la usan.

### 4.2 Los repos son privados y los cuatro builds hacen `go mod download`

Los tres repos son privados, los cuatro Dockerfiles ejecutan `go mod download`
**dentro de la imagen**, y la imagen se construye **en el servidor**, que **no
tiene credenciales de GitHub** (por eso el árbol se manda con `git archive`:
`git clone` falla con `could not read Username`).

Conclusión: **un módulo privado rompe el despliegue tal como funciona hoy.**

| Opción | ¿Funciona en el servidor? | Coste |
|---|---|---|
| **A. Repo `identity` PÚBLICO** | sí, sin tocar nada | expone la arquitectura — no secretos: aquí no hay ninguna llave ni fixture con llaves, y hay que mantenerlo así |
| **B. `go mod vendor` en cada consumidor** | sí, sin red ni credenciales | `vendor/` en los 4 repos, re-vendorizar en cada subida de versión, tocar los 4 Dockerfiles |
| C. BuildKit `--mount=type=ssh` | solo poniendo una llave de GitHub en una máquina pública | contradice el modelo de despliegue actual |
| D. `replace` relativo / `go.work` | **no**: la ruta cae fuera del contexto de build de Docker | solo sirve en local |

**Recomendación: A.** Este módulo es protocolo OIDC. Las pruebas generan su
propia llave RSA en memoria (`llaveDePega`); no hay ni un secreto en el repo, y
esa es la condición para publicarlo.

Si Brando prefiere no publicarlo, entonces **B**, y el cambio en, por ejemplo,
`pos/pos-backend/Dockerfile.prod` es:

```dockerfile
COPY pos-backend/go.mod pos-backend/go.sum ./
COPY pos-backend/vendor/ ./vendor/
# ya no hace falta `go mod download`
RUN GOGC=20 CGO_ENABLED=0 GOOS=linux go build -mod=vendor -p 1 \
    -ldflags="-s -w" -trimpath -o server .
```

**No verificado:** si el build de `pos` ocurre en el servidor o en el portátil.
Está documentado para inboxio, no para pos. Conviene confirmarlo antes de elegir
entre A y B: si pos se construye en el portátil, el problema solo afecta a
inboxio y control-tower.

### 4.3 El module path sí tiene que ser canónico

Ninguno de los cuatro módulos actuales lo es (`github.com/Brando1998/inboxio`
con el `go.mod` en `back/`, etc.). Funciona porque **nadie los importa**. Este
módulo **sí se importa**, así que el repo tiene que ser `Brando1998/identity`
con el `go.mod` **en la raíz** y `module github.com/Brando1998/identity`. En un
subdirectorio de un repo existente, `go get` no lo resuelve.

---

## 5. Versionado

- **Semver con etiquetas `v0.y.z`** mientras la frontera se mueva. `v0` permite
  romper en un *minor*, que es lo que va a pasar las primeras semanas.
- **Cada consumidor fija una versión exacta** y sube cuando le toca, con su
  propio commit:

  ```bash
  go get github.com/Brando1998/identity@v0.2.0
  go mod tidy
  go build ./... && go test ./...
  ```

- **Nada de `go.work` commiteado.** Sirve para desarrollo local cuando se tocan
  módulo y app a la vez; dentro de Docker no existe, porque el módulo está fuera
  del contexto de build. Si se usa, va en `.gitignore`.
- **Lo que hace que esto valga la pena es que los cuatro suban por separado.**
  Si un cambio obliga a bumpear los cuatro el mismo día, el cambio está mal
  pensado: significa que algo de la app se coló en el módulo.
- **Regla de compatibilidad:** no se cambia una firma pública ni un valor por
  defecto (scopes, timeouts, errores tipados) sin anotarlo en el `CHANGELOG` del
  módulo, porque el consumidor que no bumpea **no se entera de nada** — y ese es
  justamente el objetivo.
- Etiquetas previstas: `v0.1.0` = este paquete `oidc`. `v0.2.0` = `gate`.
  `v0.3.0` = `controltower` + `person`. `v0.4.0` = `introspect` + `mgmt`.

### Pruebas

```bash
go vet ./...
go test ./... -cover      # 89,0 % en oidc
```

Las pruebas **no** salen a la red: montan un Zitadel de pega con `httptest` y
generan su propia llave RSA. Las de `oidc` son la **prueba de equivalencia** del
refactor: están portadas de `pos/pos-backend/internal/sso/userinfo_test.go` (el
único test del cliente OIDC que existía en todo el ecosistema) y de
`pos/pos-backend/internal/auth/handler/sso_state_test.go`. Mientras no estén en
verde, no se toca ninguna app.

---

## 6. Decisiones de este esqueleto que se apartan del documento de auditoría

Tres, todas conscientes:

1. **El paquete se llama `oidc`, no `zitadel`.** Lo que hay aquí es el protocolo
   (Authorization Code + Private Key JWT + userinfo); las partes específicas del
   producto Zitadel —Management API, introspection de tokens cifrados— van en
   subpaquetes cuando se escriban. Si mañana hay un segundo proveedor, la
   frontera ya está donde toca.
2. **`UnusablePasswordHash` vive en `oidc`, no en la raíz del módulo.** La
   auditoría la ponía en `package identity`. Se queda aquí para que el puente de
   cada app importe **una** ruta en vez de dos; es parte del alta de un usuario
   federado y hoy vive en el mismo fichero que se está subiendo. El nombre de la
   **columna** sigue siendo de cada app (`PasswordHash` en inboxio, `Password`
   en pos).
3. **Un rol con varios `orgId` ahora devuelve siempre el mismo.** El código
   original hacía `break` tras el primero, y recorrer un mapa de Go da **orden
   aleatorio**: con la misma respuesta de Zitadel podía devolver un `orgId`
   distinto en cada login. Aquí se coge el menor alfabéticamente. Con un solo
   `orgId` —el caso normal— el resultado es **idéntico**, así que no puede
   romper ningún login que hoy funcione. Está anotado en `doc.go` (punto 6) y
   tiene prueba que se repite 20 veces para que el azar no tape una regresión.

Además, en todo el código nuevo la errata **«Zitedel» está corregida a
«Zitadel»** — convivía en los dos ficheros originales, incluido el de inboxio,
que se llama `zitadel.go` y dice «Zitedel» por dentro.
