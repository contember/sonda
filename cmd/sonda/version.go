package main

import "runtime/debug"

// buildVersion returns the version Go recorded in the binary: the tag for a release build and
// for go install, a pseudo-version with the commit for a build from another commit.
func buildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" {
		return "(devel)"
	}
	return info.Main.Version
}
