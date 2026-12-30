package installer

import _ "embed"

// EmbeddedIconICO holds the multi-resolution Loom application icon embedded at build time.
//
//go:embed loom.ico
var EmbeddedIconICO []byte
