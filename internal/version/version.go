package version

// Version is the application semantic version (overridable via -ldflags "-X loom/internal/version.Version=...").
var Version = "1.2.0"

const (
	RepoOwner = "Osm4Nx"
	RepoName  = "loom"
	RepoURL   = "https://github.com/Osm4Nx/loom"
)

// UserAgent returns the User-Agent string sent on HTTP requests made by Loom.
func UserAgent() string {
	return "Loom/" + Version
}
