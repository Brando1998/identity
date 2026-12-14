module github.com/Brando1998/identity

// OJO: 1.25, no 1.26, y no es un descuido.
//
// pos-backend y dian-service declaran `go 1.25` y se construyen con
// golang:1.25-alpine. Un modulo compartido que declare `go 1.26` rompe el build
// de los dos con "go.mod requires go >= 1.26". inboxio (1.26.0) y control-tower
// (1.26.8) compilan sin problema contra un modulo que pide menos.
//
// Consecuencia practica: aqui no se usa sintaxis ni biblioteca estandar
// posterior a 1.25. Subir esta linea obliga a subir los cuatro consumidores el
// mismo dia, que es justo lo que el modulo existe para evitar.
go 1.25

require github.com/golang-jwt/jwt/v5 v5.3.1
