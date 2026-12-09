package cmd

import (
	"fmt"

	"github.com/cli/go-gh/v2/pkg/auth"
)

// requireAuthentication fails before any request when GitHub CLI has no token
// for host, naming what the user needs to do.
func requireAuthentication(host string) error {
	if token, _ := auth.TokenForHost(host); token != "" {
		return nil
	}
	return fmt.Errorf("not authenticated to %s: run `gh auth login --hostname %s`, "+
		"or provide a token through an environment variable supported by gh (see `gh help environment`)", host, host)
}
