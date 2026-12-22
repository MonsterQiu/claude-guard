package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// macOS lets no program in a sandbox, as Claude Code is, hand switches to an app that it opens: the
// protected browser would come up as the user's everyday one. So it is the gateway, outside of the
// sandbox, that opens the pages Claude Code wants the user to see.

const (
	openLinkPath = "/furci/open-link"
	// openLinkHeader is there for websites. One in the user's browser can send requests to this
	// computer, too, but not with a header of its own.
	openLinkHeader = "X-Furci-Open-Link"
)

// LinkOpener opens link in the protected browser, which goes online through the gateway on port.
type LinkOpener func(port int, link, timezone string) error

// WithLinkOpener has the gateway open the links that RequestOpenLink asks for.
func WithLinkOpener(open LinkOpener) RelayOption {
	return func(r *RelayServer) {
		r.openLink = open
	}
}

type openLinkRequest struct {
	Link     string `json:"link"`
	Timezone string `json:"timezone"`
}

func (r *RelayServer) handleOpenLink(w http.ResponseWriter, req *http.Request) {
	port := r.Port()
	if r.openLink == nil {
		http.NotFound(w, req)
		return
	}
	// Another name for this computer is that of a website which has it lead here.
	if req.Method != http.MethodPost || req.Header.Get(openLinkHeader) == "" || req.Host != fmt.Sprintf("127.0.0.1:%d", port) {
		http.Error(w, "Furci: not allowed", http.StatusForbidden)
		return
	}
	var ask openLinkRequest
	if err := json.NewDecoder(io.LimitReader(req.Body, 32<<10)).Decode(&ask); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	link := ClaudeLink(ask.Link)
	if link == "" {
		http.Error(w, "这不是 Claude 网站的链接", http.StatusBadRequest)
		return
	}
	if err := r.openLink(port, link, ask.Timezone); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RequestOpenLink has the gateway on port open link, one of Claude's, in the protected browser.
func RequestOpenLink(ctx context.Context, port int, link, timezone string) error {
	body, err := json.Marshal(openLinkRequest{Link: link, Timezone: timezone})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", port, openLinkPath), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set(openLinkHeader, "1")
	tr := &http.Transport{DialContext: (&net.Dialer{Timeout: time.Second}).DialContext} // not by way of $HTTP_PROXY
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return errors.New("浏览器一直没有打开，请再试一次")
		}
		return errors.New("Furci 的网关没有在运行")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	why, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode == http.StatusOK { // what a gateway before v1.6.0 says to everything
		return errors.New("Furci 需要重启才能打开登录页，请退出后重新打开它")
	}
	return errors.New(strings.TrimSpace(string(why)))
}
