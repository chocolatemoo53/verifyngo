package main

import (
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

const (
	replayPrefix   = "__replay_"
	maxReplayBytes = 16 << 10
)

type replayField struct {
	Name, Value string
}

func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	o, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && o.Host != "" && o.Host == r.Host
}

func replayValues(r *http.Request) url.Values {
	if r.Method != http.MethodPost || !sameOrigin(r) {
		return nil
	}
	if r.URL.Path == "/__verify" {
		out := url.Values{}
		for k, v := range r.PostForm {
			if name, ok := strings.CutPrefix(k, replayPrefix); ok && name != "" {
				out[name] = v
			}
		}
		return out
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/x-www-form-urlencoded" || r.ContentLength <= 0 || r.ContentLength > maxReplayBytes {
		return nil
	}
	if err := r.ParseForm(); err != nil {
		return nil
	}
	return r.PostForm
}

var sensitiveFieldNames = map[string]bool{
	"password": true, "pwd": true, "passwd": true, "pass": true,
	"secret": true, "token": true, "api_key": true, "apikey": true,
	"access_token": true, "auth": true, "authorization": true,
	"credit_card": true, "card_number": true, "cvv": true, "cvc": true, "ssn": true,
}

func isSensitiveFieldName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if sensitiveFieldNames[lower] {
		return true
	}
	for s := range sensitiveFieldNames {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

func replayFields(v url.Values) []replayField {
	names := make([]string, 0, len(v))
	for name := range v {
		if isSensitiveFieldName(name) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var out []replayField
	for _, name := range names {
		for _, value := range v[name] {
			out = append(out, replayField{name, value})
		}
	}
	return out
}

var continueTpl = template.Must(tpl.New("continue").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{{if and .Correct (not .Fields)}}<meta http-equiv="refresh" content="1;url={{.Action}}">{{end}}
<title>{{if .Correct}}That's correct.{{else}}Continuing{{end}}</title>
{{template "styles" .}}
</head><body class="verifyngo-challenge">
<main class="verifyngo-card">
  {{if .LogoURL}}<img class="verifyngo-logo" src="{{.LogoURL}}" alt="">{{end}}
  <h1 class="verifyngo-title">{{if .Correct}}That's correct.{{else}}Verified{{end}}</h1>
  <p class="verifyngo-status" role="status">{{if .Fields}}Sending your request again.{{else}}Taking you back now.{{end}}</p>
  {{if .Sound}}<audio autoplay src="{{.Sound}}"></audio>{{end}}
  {{if .Fields}}<form id="resubmit" method="POST" action="{{.Action}}">
  {{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
  {{end}}<button type="submit" class="verifyngo-submit">Continue</button>
  </form>
  <script nonce="{{.Nonce}}">setTimeout(function () { document.getElementById('resubmit').submit(); }, {{.Delay}});</script>
  {{else}}<a class="verifyngo-submit" href="{{.Action}}">Continue</a>{{end}}
</main>
</body></html>`))

func finishVerify(w http.ResponseWriter, r *http.Request, cfg *Config, returnTo string, correct bool) {
	fields := replayFields(replayValues(r))
	nonce, err := cspNonce()
	if err != nil || (len(fields) == 0 && !correct) {
		http.Redirect(w, r, returnTo, http.StatusFound)
		return
	}
	data := brandingData(cfg, nonce)
	data["Action"] = returnTo
	data["Fields"] = fields
	data["Correct"] = correct
	data["Delay"] = 0
	if correct {
		data["Sound"] = template.URL(soundCorrect)
		data["Delay"] = 900
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", buildCSP(cfg, nonce, ""))
	_ = continueTpl.Execute(w, data)
}
