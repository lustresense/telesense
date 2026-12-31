//go:build embed_payload

package main

import _ "embed"

//go:embed payload/telesense.exe
var embeddedCLIBinary []byte

//go:embed payload/telesense-app.exe
var embeddedAppBinary []byte
