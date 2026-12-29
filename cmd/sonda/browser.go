package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/client"
	"github.com/contember/sonda/internal/token"
)

// errNoBrowserSignIn: the server is older than the browser sign-in or has no admin.oauth.
var errNoBrowserSignIn = errors.New("this Sonda server has no browser sign-in; create a token in its admin UI and run sonda auth login --with-token")

// signInRequestTimeout keeps one stalled answer from outlasting the wait.
const signInRequestTimeout = 10 * time.Second

// Variables, so tests neither wait nor open a browser.
var (
	signInPoll    = 2 * time.Second
	signInTimeout = 10 * time.Minute
	openBrowser   = startBrowser
)

// browserLogin makes a token, asks the person to approve its hash in the browser and waits until
// the server knows it. The token itself is sent only as this tool's own credential.
func browserLogin(out io.Writer, baseURL, name string, open bool) (secret, identity string, err error) {
	secret, hash := token.New()
	request := token.Request{Hash: hash, Name: name}
	c := client.New(baseURL, secret).WithTimeout(signInRequestTimeout)
	answer, err := askSignIn(c)
	if err != nil {
		return "", "", err
	}
	page, err := url.Parse(answer.URL)
	if err != nil {
		return "", "", fmt.Errorf("the server sent an invalid sign-in address %q", answer.URL)
	}
	origin, err := token.Origin(baseURL)
	if err != nil {
		return "", "", err
	}
	// The server knows the token from the first question, so it must not send the person to
	// another Sonda to approve it. The code is bound to the address too, against a redirect.
	if pageOrigin, err := token.Origin(answer.URL); err != nil || pageOrigin != origin {
		return "", "", fmt.Errorf("this server signs people in at another address, %q; if you know that address, run sonda auth login with it as --url, or use --with-token", answer.URL)
	}
	code, err := request.Code(origin)
	if err != nil {
		return "", "", err
	}
	page.RawQuery = request.Values().Encode()

	fmt.Fprintf(out, "Open this page in your browser:\n\n  %s\n\nand type this code there:\n\n  %s\n\n", page, code)
	if open {
		openBrowser(page.String())
	}
	fmt.Fprintf(out, "Waiting for you to confirm (%d minutes at most) ...\n", int(signInTimeout.Minutes()))

	deadline := time.Now().Add(signInTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		time.Sleep(signInPoll)
		answer, err := askSignIn(c)
		switch {
		case err == nil && answer.Identity != "":
			return secret, answer.Identity, nil
		case err != nil && !temporary(err):
			return "", "", err
		}
		lastErr = err
	}
	if lastErr != nil {
		return "", "", fmt.Errorf("the sign-in was not confirmed in time; the last answer of the server: %w", lastErr)
	}
	return "", "", errors.New("the sign-in was not confirmed in time; run sonda auth login again")
}

func askSignIn(c *client.Client) (api.SignIn, error) {
	body, err := c.Get("/v1/sign-in", nil)
	var apiErr *client.Error
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
		return api.SignIn{}, errNoBrowserSignIn
	}
	if err != nil {
		return api.SignIn{}, err
	}
	var resp api.Response[api.SignIn]
	if err := json.Unmarshal(body, &resp); err != nil {
		return api.SignIn{}, fmt.Errorf("decode response: %w", err)
	}
	return resp.Data, nil
}

// temporary reports whether asking again can help: a restart of the server or a lost network
// must not lose a sign-in the person is about to confirm.
func temporary(err error) bool {
	var apiErr *client.Error
	return errors.As(err, &apiErr) && (apiErr.Status == 0 || apiErr.Status == http.StatusTooManyRequests || apiErr.Status >= 500)
}

// hasBrowser is false where opening one would do nothing or open it on another machine.
func hasBrowser() bool {
	if os.Getenv("SSH_CONNECTION") != "" {
		return false
	}
	return runtime.GOOS != "linux" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// startBrowser ignores failures: the page's address is printed as well.
func startBrowser(address string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", address)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", address)
	default:
		cmd = exec.Command("xdg-open", address)
	}
	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}

func defaultTokenName() string {
	host, err := os.Hostname()
	if err != nil {
		host = ""
	}
	return token.CleanName(host, "command line")
}
