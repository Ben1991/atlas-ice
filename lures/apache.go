package main

// What the Apache in front of the decoy website says by itself: its error pages,
// and a few requests so common that no model has to think about them.

import (
	"bytes"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// the version Ubuntu 22.04 ships
const webServer = "Apache/2.4.52 (Ubuntu)"

func apachePage(code int, host string) string {
	title, text := "Not Found", "The requested URL was not found on this server."
	if code == http.StatusBadRequest {
		title, text = "Bad Request", "Your browser sent a request that this server could not understand.<br />\n"
	}
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = host, "80"
	}
	if name == "" {
		name = MachineFQDN
	}
	return fmt.Sprintf("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>%d %s</title>\n</head><body>\n<h1>%s</h1>\n<p>%s</p>\n<hr>\n<address>%s Server at %s Port %s</address>\n</body></html>\n",
		code, title, title, text, webServer, html.EscapeString(cutHost(name)), html.EscapeString(cutHost(port)))
}

func apacheError(w http.ResponseWriter, r *http.Request, code int) {
	w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
	w.WriteHeader(code)
	io.WriteString(w, apachePage(code, r.Host))
}

func notFound(w http.ResponseWriter, r *http.Request) { apacheError(w, r, http.StatusNotFound) }

// fixedAnswer takes the requests that every scanner sends the same way. The answer
// is the same each time, and costs nothing of the daily AI limit.
func fixedAnswer(on map[string]bool, w http.ResponseWriter, r *http.Request) bool {
	switch p := r.URL.Path; {
	case r.Method == "PRI" || p == "*": // the HTTP/2 greeting: this Apache speaks 1.1 only
		w.Header().Set("Connection", "close")
		apacheError(w, r, http.StatusBadRequest)
	case p == "/favicon.ico":
		notFound(w, r)
	case p == "/admin/v2/clusters": // as the Pulsar decoy says on its own port
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, pulsarLists["clusters"])
	case p == "/console/login/LoginForm.jsp":
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		w.Header().Set("X-Powered-By", "Servlet/3.1 JSP/2.3")
		io.WriteString(w, wlLogin)
	case p == "/phpinfo.php":
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		io.WriteString(w, phpInfo(on["bait"], r))
	default:
		return false
	}
	return true
}

func phpInfo(bait bool, r *http.Request) string {
	const v = "8.1.2-1ubuntu2.14"
	var b strings.Builder
	b.WriteString("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"DTD/xhtml1-transitional.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\"><head>\n" +
		"<style type=\"text/css\">\nbody {background-color: #fff; color: #222; font-family: sans-serif;}\npre {margin: 0; font-family: monospace;}\ntable {border-collapse: collapse; border: 0; width: 934px; box-shadow: 1px 2px 3px #ccc;}\n.center {text-align: center;}\n.center table {margin: 1em auto; text-align: left;}\ntd, th {border: 1px solid #666; font-size: 75%; vertical-align: baseline; padding: 4px 5px;}\n.e {background-color: #ccf; width: 300px; font-weight: bold;}\n.h {background-color: #99c; font-weight: bold;}\n.v {background-color: #ddd; max-width: 300px; overflow-x: auto; word-wrap: break-word;}\n</style>\n" +
		"<title>PHP " + v + " - phpinfo()</title><meta name=\"ROBOTS\" content=\"NOINDEX,NOFOLLOW,NOARCHIVE\" /></head>\n<body><div class=\"center\">\n<table>\n<tr class=\"h\"><td>\n<h1 class=\"p\">PHP Version " + v + "</h1>\n</td></tr>\n</table>\n")
	table := func(title string, head string, rows ...string) {
		if title != "" {
			b.WriteString("<h2>" + title + "</h2>\n")
		}
		b.WriteString("<table>\n" + head)
		for i := 0; i+1 < len(rows); i += 2 {
			fmt.Fprintf(&b, "<tr><td class=\"e\">%s </td><td class=\"v\">%s </td></tr>\n", html.EscapeString(rows[i]), html.EscapeString(rows[i+1]))
		}
		b.WriteString("</table>\n")
	}
	pair := "<tr class=\"h\"><th>Variable</th><th>Value</th></tr>\n"
	table("", "",
		"System", "Linux "+MachineHostname+" "+MachineKernel+" x86_64",
		"Build Date", "Aug 18 2023 11:41:11", "Build System", "Linux", "Server API", "Apache 2.0 Handler",
		"Virtual Directory Support", "disabled", "Configuration File (php.ini) Path", "/etc/php/8.1/apache2",
		"Loaded Configuration File", "/etc/php/8.1/apache2/php.ini", "Scan this dir for additional .ini files", "/etc/php/8.1/apache2/conf.d",
		"PHP API", "20210902", "PHP Extension", "20210902", "Zend Extension", "420210902", "Debug Build", "no", "Thread Safety", "disabled",
		"Registered PHP Streams", "https, ftps, compress.zlib, php, file, glob, data, http, ftp, phar",
		"Registered Stream Socket Transports", "tcp, udp, unix, udg, ssl, tls, tlsv1.0, tlsv1.1, tlsv1.2, tlsv1.3")
	table("apache2handler", "", "Apache Version", webServer, "Apache API Version", "20120211", "Hostname:Port", MachineFQDN+":80",
		"User/Group", "www-data(33)/33", "Server Root", "/etc/apache2")
	table("Core", "<tr class=\"h\"><th>Directive</th><th>Local Value</th></tr>\n", "allow_url_fopen", "On", "allow_url_include", "Off", "disable_functions", "no value",
		"display_errors", "Off", "expose_php", "Off", "file_uploads", "On", "memory_limit", "128M", "open_basedir", "no value", "post_max_size", "8M", "upload_max_filesize", "2M")
	table("mysqli", "", "MysqlI Support", "enabled", "Client API library version", "mysqlnd "+v)
	env := []string{"APACHE_RUN_DIR", "/var/run/apache2", "APACHE_RUN_USER", "www-data", "APACHE_LOG_DIR", "/var/log/apache2", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin", "PWD", "/"}
	if bait { // the same as in the bait wp-config
		env = append(env, "DB_NAME", "wp_office", "DB_USER", "wp_admin", "DB_PASSWORD", "Spr1ngtime!2024", "DB_HOST", "localhost")
	}
	table("Environment", pair, env...)
	table("PHP Variables", pair, "$_SERVER['HTTP_HOST']", cutHost(r.Host), "$_SERVER['SERVER_SOFTWARE']", webServer, "$_SERVER['SERVER_ADDR']", MachinePublicIP,
		"$_SERVER['SERVER_PORT']", "80", "$_SERVER['REMOTE_ADDR']", clientIP(r), "$_SERVER['DOCUMENT_ROOT']", "/var/www/html", "$_SERVER['SCRIPT_FILENAME']", "/var/www/html/phpinfo.php")
	b.WriteString("</div></body></html>")
	return b.String()
}

// The model words "not found" differently every time, and with status 200. Where it
// says so, or says nothing at all, the visitor gets Apache's own page.
var reModelLost = regexp.MustCompile(`(?i)<(title|h1)>\s*(error\s*)?(404\b[^<]*|(page )?not found)\s*</`)

const modelPeek = 64 << 10

func honestPage(resp *http.Response) error {
	if resp.Header.Get("Content-Encoding") != "" {
		return nil
	}
	head, err := io.ReadAll(io.LimitReader(resp.Body, modelPeek))
	if err != nil {
		return err // the proxy then shows the same page
	}
	text := bytes.TrimSpace(head)
	lost := len(text) == 0 || reModelLost.Match(text) || bytes.HasPrefix(text, []byte("H4sI")) // gzip as base64: unreadable
	if !lost && resp.StatusCode < 500 {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
		return nil
	}
	resp.Body.Close()
	page := apachePage(http.StatusNotFound, resp.Request.Host)
	resp.StatusCode, resp.Status = http.StatusNotFound, ""
	resp.Header = http.Header{"Content-Type": {"text/html; charset=iso-8859-1"}, "Content-Length": {strconv.Itoa(len(page))}}
	resp.ContentLength = int64(len(page))
	resp.TransferEncoding, resp.Trailer = nil, nil
	resp.Body = io.NopCloser(strings.NewReader(page))
	return nil
}
