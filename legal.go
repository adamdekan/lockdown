// Package lockdown carries the license texts, which have to come with every
// copy of the program, also when it is a single file.
package lockdown

import _ "embed"

//go:embed LICENSE
var License string

//go:embed NOTICE
var Notice string

//go:embed THIRD_PARTY_NOTICES.txt
var ThirdParty string
