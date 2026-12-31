package version

// Version is the application semantic version (overridable via -ldflags "-X loom/internal/version.Version=...").
var Version = "1.1.4"

const (
	RepoOwner = "Osm4Nx"
	RepoName  = "loom"
	RepoURL   = "https://github.com/Osm4Nx/loom"
)

// UserAgent returns the User-Agent string sent on HTTP requests made by Loom.
func UserAgent() string {
	return "Loom/" + Version
}
