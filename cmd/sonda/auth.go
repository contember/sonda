package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/contember/sonda/internal/client"
	"github.com/contember/sonda/internal/token"
)

func (a *app) authCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Manage the stored Sonda credentials",
	}
	cmd.AddCommand(a.loginCmd())
	return cmd
}

func (a *app) loginCmd() *cobra.Command {
	var web, withToken bool
	var name string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in through the browser, or with a token, and save it to ~/.config/sonda/config.yaml",
		Long: "Sign in to a Sonda server and save its URL and your token to ~/.config/sonda/config.yaml with mode 0600.\n\n" +
			"In a terminal, the browser opens and you confirm the code shown here. The token is made on this\n" +
			"computer and never passes through the browser. When the server has no browser sign-in, or with\n" +
			"--with-token, the token is read without echo.\n\n" +
			"Without a terminal, the token is read from stdin, or --web signs in through the browser:\n" +
			"  sonda auth login --url https://sonda.example.com < token.txt\n" +
			"  sonda auth login --url https://sonda.example.com --web",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := configPath()
			if err != nil {
				return err
			}
			existing, err := readConfig(path)
			if err != nil {
				return err
			}
			if err := token.ValidateName(name); err != nil {
				return fmt.Errorf("--name: %w", err)
			}
			stdin, interactive := cmd.InOrStdin().(*os.File)
			interactive = interactive && isTerminal(stdin)
			in := bufio.NewReader(cmd.InOrStdin())
			prompt := cmd.ErrOrStderr()

			baseURL := firstNonEmpty(a.url, os.Getenv("SONDA_URL"), existing.URL)
			if baseURL == "" {
				if !interactive {
					return errors.New("pass --url or set SONDA_URL")
				}
				fmt.Fprint(prompt, "Sonda URL: ")
				line, err := in.ReadString('\n')
				if err != nil {
					return err
				}
				if baseURL = strings.TrimSpace(line); baseURL == "" {
					return errors.New("the URL must not be empty")
				}
			}

			var secret, identity string
			if web || (interactive && !withToken) {
				secret, identity, err = browserLogin(prompt, baseURL, name, interactive && hasBrowser())
				if errors.Is(err, errNoBrowserSignIn) && !web {
					fmt.Fprintln(prompt, "This Sonda server has no browser sign-in. Paste a token instead.")
				} else if err != nil {
					return err
				}
			}
			if secret == "" {
				if secret, err = readToken(stdin, in, prompt, interactive); err != nil {
					return err
				}
				if _, err := client.New(baseURL, secret).Get("/v1/services", nil); err != nil {
					return err
				}
			}
			if err := saveConfig(path, fileConfig{URL: baseURL, Token: secret}); err != nil {
				return err
			}
			as := ""
			if identity != "" {
				as = " as " + identity
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Logged in to %s%s. Saved to %s.\n", baseURL, as, path)
			if os.Getenv("SONDA_TOKEN") != "" {
				fmt.Fprintln(prompt, "warning: SONDA_TOKEN is set and takes precedence over the saved token")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&web, "web", false, "sign in through the browser even without a terminal, where it only prints the link and waits")
	cmd.Flags().BoolVar(&withToken, "with-token", false, "read a token instead of opening the browser")
	cmd.Flags().StringVar(&name, "name", defaultTokenName(), "what to call this computer in the list of your sign-ins")
	cmd.MarkFlagsMutuallyExclusive("web", "with-token")
	return cmd
}

// readToken reads a token from the terminal without echo, or from stdin.
func readToken(stdin *os.File, in *bufio.Reader, prompt io.Writer, interactive bool) (string, error) {
	var secret string
	if interactive {
		fmt.Fprint(prompt, "Token: ")
		typed, err := term.ReadPassword(int(stdin.Fd()))
		fmt.Fprintln(prompt)
		if err != nil {
			return "", err
		}
		secret = string(typed)
	} else {
		line, err := in.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		secret = line
	}
	if secret = strings.TrimSpace(secret); secret == "" {
		return "", errors.New("no token given; pass it on stdin, or use --web to sign in through the browser")
	}
	return secret, nil
}
