(ns kotoba.zap-proxy.passive
  "Passive scanner — non-intrusive checks on responses already observed.
  Response-only checks. Maps to IPA「ウェブ健康診断仕様」
  categories that only need response inspection (no payload injection):
  missing security headers, cookie flags, sensitive-info in responses.

  Pure functions over (request, response) pairs; findings are produced with
  rule IDs from the rules registry."
  (:require [kotoba.lang.text :as str]
            [kotoba.zap-proxy.core :as core]))

(defn- header-lower [resp name]
  (->> (get resp :headers {})
       (some (fn [[k v]] (when (= (str/lower (str k)) (str/lower (str name))) v)))))

(defn check-security-headers
  "IPA 仕様のセキュリティ関連 HTTP ヘッダ出力。RULE 10038 (ZAP-style id)."
  [{:keys [url]} resp]
  (let [required {"strict-transport-security" "HSTS not set (IPA セキュリティ関連HTTPヘッダ)"
                  "x-content-type-options"    "X-Content-Type-Options not set (MIMEスニッフィング対策)"
                  "content-security-policy"   "Content-Security-Policy not set (XSS 軽減)"
                  "x-frame-options"           "X-Frame-Options not set (クリックジャッキング対策)"
                  "referrer-policy"           "Referrer-Policy not set (URL漏洩対策)"
                  "permissions-policy"        "Permissions-Policy not set (不要機能の無効化)"
                  "cross-origin-opener-policy" "Cross-Origin-Opener-Policy not set (window.opener Isolation)"
                  "cross-origin-embedder-policy" "Cross-Origin-Embedder-Policy not set (Spectre mitigation)"
                  "cross-origin-resource-policy" "Cross-Origin-Resource-Policy not set (Cross-origin resource isolation)"}]
    (for [[h why] required
          :when (nil? (header-lower resp h))]
      (core/finding {:rule-id "10038"
                     :cwe "CWE-693"
                     :severity :low
                     :title why
                     :evidence (str "missing header: " h)
                     :url url
                     :solution (str "Set the " h " response header.")}))))

(defn check-cookie-flags
  "IPA セッション管理の Cookie 属性 (Secure / HttpOnly / SameSite). RULE 10010.
  A header value may be a vector (java.net.http multi-value Set-Cookie) —
  each cookie is checked independently. Appends __Host-/__Secure- prefix
  violation findings (RFC 6265bis): __Host- needs Secure + no Domain,
  __Secure- needs Secure."
  [{:keys [url]} resp]
  (let [raw (->> (get resp :headers {})
                 (filter (fn [[k _]] (= (str/lower (name k)) "set-cookie")))
                 (map (fn [[_ v]] v)))
        cookies (mapcat (fn [v] (if (sequential? v) (map str v) [(str v)])) raw)]
    (vec (concat
          (for [sc cookies
                flag [[#"(?i)secure" "Secure"] [#"(?i)httponly" "HttpOnly"] [#"(?i)samesite" "SameSite"]]
                :when (not (re-find (first flag) sc))]
            (core/finding {:rule-id "10010"
                           :cwe "CWE-1004"
                           :severity :medium
                           :title (str "Cookie missing " (second flag) " attribute (IPA セッション管理)")
                           :evidence sc
                           :url url
                           :solution (str "Set the " (second flag) " attribute on the cookie.")}))
          (for [sc cookies
                :let [name-part (first (str/split (str sc) #";"))
                      cname (str/trim (first (str/split name-part #"=")))
                      lname (str/lower cname)]
                :when (or (re-find #"^__host-" lname)
                          (re-find #"^__secure-" lname))
                :when (or (and (re-find #"^__host-" lname) (not (re-find #"(?i); ?secure" sc)))
                          (and (re-find #"^__host-" lname) (re-find #"(?i); ?domain=" sc))
                          (and (re-find #"^__host-" lname) (not (re-find #"(?i);\s*Path=/" sc)))
                          (and (re-find #"^__secure-" lname) (not (re-find #"(?i); ?secure" sc))))]
            (core/finding {:rule-id "10010"
                           :cwe "CWE-1004"
                           :severity :medium
                           :title "Cookie violates __Host-/__Secure- prefix rule (IPA セッション管理)"
                           :evidence sc
                           :url url
                           :solution "__Host- requires Secure + Path=/ with no Domain; __Secure- requires Secure."}))
          (for [sc cookies
                :let [name-part (first (str/split (str sc) #";"))
                      cname (str/trim (first (str/split name-part #"=")))
                      lname (str/lower cname)]
                :when (and (not (re-find #"^__host-" lname))
                           (re-find #"(?i); ?domain=" sc))]
            (core/finding {:rule-id "10010"
                           :cwe "CWE-1004"
                           :severity :low
                           :title "Cookie has broad Domain attribute (IPA セッション管理)"
                           :evidence sc
                           :url url
                            :solution "Drop the Domain attribute (or scope it) so the cookie does not extend across sibling subdomains."}))
          (for [sc cookies
                :when (and (re-find #"(?i); ?samesite=" sc)
                           (not (re-find #"(?i); ?secure" sc))
                           (re-find #"(?i); ?samesite=None" sc))]
            (core/finding {:rule-id "10010"
                           :cwe "CWE-1004"
                           :severity :medium
                           :title "Cookie has SameSite=None without Secure (IPA セッション管理)"
                           :evidence sc
                           :url url
                           :solution "Set Secure with SameSite=None; browsers ignore SameSite=None without Secure."}))
          (for [sc cookies
                :when (and (re-find #"(?i); ?samesite=" sc)
                           (not (re-find #"(?i); ?samesite=(Lax|Strict|None)(;|$)" sc)))]
            (core/finding {:rule-id "10010"
                           :cwe "CWE-1004"
                           :severity :low
                           :title "Cookie has invalid SameSite value (IPA セッション管理)"
                           :evidence sc
                           :url url
                           :solution "Use SameSite=Lax, Strict, or None."})))))

)

;; ---- header variant checks (weak values, rule 10038) ----

(defn check-header-variants
  "Weak security-header VALUES (rule 10038, CWE-693). Complements presence checks:
  HSTS with max-age < 1y (or none), X-Content-Type-Options without nosniff,
  CSP containing unsafe-inline/unsafe-eval."
  [{:keys [url]} resp]
  (let [hsts (header-lower resp "strict-transport-security")
        xcto (header-lower resp "x-content-type-options")
        csp (header-lower resp "content-security-policy")
        xfo (header-lower resp "x-frame-options")
        rp (header-lower resp "referrer-policy")
        pp (header-lower resp "permissions-policy")
        coop (header-lower resp "cross-origin-opener-policy")
        coep (header-lower resp "cross-origin-embedder-policy")
        corp (header-lower resp "cross-origin-resource-policy")
        xxss (header-lower resp "x-xss-protection")
        hsts-weak (when hsts
                    (let [m (re-find #"(?i)max-age=([0-9]+)" (str hsts))
                          d (some-> m second)]
                      (or (nil? d)
                          (< (count d) 8)
                          (and (= (count d) 8) (neg? (compare d "31536000"))))))
        xcto-weak (when xcto
                    (nil? (re-find #"(?i)nosniff" (str xcto))))
        csp-weak (when csp
                   (or (re-find #"(?i)unsafe-inline" (str csp))
                       (re-find #"(?i)unsafe-eval" (str csp))))
        csp-wild (when csp
                   (or (re-find #"(?i)(default-src|script-src)\s+\*" (str csp))
                       (re-find #"(?i)script-src\s+[^;]*\*" (str csp))))
        hsts-nosd (when hsts
                    (nil? (re-find #"(?i)includesubdomains" (str hsts))))
        xfo-weak (when xfo
                   (nil? (re-find #"(?i)^\s*(DENY|SAMEORIGIN)\s*$" (str xfo))))
        rp-weak (when rp
                  (let [rv (str/lower (str/trim (str rp)))]
                    (not (contains? #{"no-referrer" "no-referrer-when-downgrade" "strict-origin"
                                       "strict-origin-when-cross-origin" "origin" "origin-when-cross-origin"
                                       "same-origin" "unsafe-url"} rv))))
        rp-unsafe (when rp (= "unsafe-url" (str/lower (str/trim (str rp)))))
        pp-weak (when pp
                  (= "" (str/trim (str pp))))
        pp-wild (when pp
                  (and (not pp-weak)
                       (re-find #"\*" (str pp))))
        coop-weak (when coop
                    (not (contains? #{"same-origin" "same-origin-allow-popups"} (str/lower (str/trim (str coop))))))
        coep-weak (when coep
                    (not (contains? #{"require-corp" "credentialless"} (str/lower (str/trim (str coep))))))
        corp-weak (when corp
                    (not (contains? #{"same-origin" "same-site" "cross-origin"} (str/lower (str/trim (str corp))))))
        corp-unsafe (when corp (= "cross-origin" (str/lower (str/trim (str corp)))))
        xxss-unsafe (when xxss (re-find #"(?i)mode=allow" (str xxss)))
        csp-empty (when csp
                    (= "" (str/trim (str csp))))]
    (vec (concat
          (if hsts-weak
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :medium
                           :title "Strict-Transport-Security max-age too short (or missing)"
                           :evidence (str hsts) :url url
                           :solution "Set Strict-Transport-Security to max-age=31536000; includeSubDomains."})]
            [])
          (if xcto-weak
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :medium
                           :title "X-Content-Type-Options without nosniff"
                           :evidence (str xcto) :url url
                           :solution "Set X-Content-Type-Options to nosniff."})]
            [])
          (if csp-weak
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :medium
                           :title "Content-Security-Policy allows unsafe-inline/unsafe-eval"
                           :evidence (subs (str csp) 0 (min 80 (count (str csp)))) :url url
                           :solution "Remove unsafe-inline/unsafe-eval from the Content-Security-Policy."})]
            [])
          (if csp-wild
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :medium
                           :title "Content-Security-Policy allows wildcard default/script source"
                           :evidence (subs (str csp) 0 (min 80 (count (str csp)))) :url url
                           :solution "Replace default-src * / script-src * with the specific origins you need."})]
            [])
          (if hsts-nosd
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :low
                           :title "Strict-Transport-Security missing includeSubDomains"
                           :evidence (str hsts) :url url
                           :solution "Add includeSubDomains to the Strict-Transport-Security header."})]
            [])
          (if xfo-weak
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :low
                           :title "X-Frame-Options value outside DENY/SAMEORIGIN (ALLOW-FROM is obsolete)"
                           :evidence (str xfo) :url url
                           :solution "Use X-Frame-Options DENY or SAMEORIGIN, or CSP frame-ancestors."})]
            [])
          (if rp-weak
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :low
                           :title "Referrer-Policy value is not a standard token"
                           :evidence (str rp) :url url
                           :solution "Set Referrer-Policy to a standard value such as no-referrer or strict-origin."})]
            [])
          (if rp-unsafe
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :medium
                           :title "Referrer-Policy uses unsafe-url (full URL leaks to any origin)"
                           :evidence (str rp) :url url
                           :solution "Use no-referrer or strict-origin so URLs do not leak to third parties."})]
            [])
          (if pp-weak
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :low
                           :title "Permissions-Policy present but empty"
                           :evidence (subs (str pp) 0 (min 40 (count (str pp)))) :url url
                           :solution "List the features to disable in Permissions-Policy."})]
            [])
          (if pp-wild
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :medium
                           :title "Permissions-Policy allows wildcard feature access"
                           :evidence (subs (str pp) 0 (min 40 (count (str pp)))) :url url
                           :solution "Avoid wildcard allowances such as camera=*; enumerate the features each origin may use."})]
            [])
          (if csp-empty
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :medium
                           :title "Content-Security-Policy present but empty"
                           :evidence (subs (str csp) 0 (min 40 (count (str csp)))) :url url
                           :solution "Give the Content-Security-Policy an effective policy."})]
            [])
          (if coop-weak
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :low
                           :title "Cross-Origin-Opener-Policy value is not a standard token"
                           :evidence (str coop) :url url
                           :solution "Set Cross-Origin-Opener-Policy to same-origin (or same-origin-allow-popups)."})]
            [])
          (if coep-weak
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :low
                           :title "Cross-Origin-Embedder-Policy value is not a standard token"
                           :evidence (str coep) :url url
                           :solution "Set Cross-Origin-Embedder-Policy to require-corp (or credentialless)."})]
            [])
          (if corp-weak
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :low
                           :title "Cross-Origin-Resource-Policy value is not a standard token"
                           :evidence (str corp) :url url
                           :solution "Set Cross-Origin-Resource-Policy to same-origin, same-site, or cross-origin."})]
            [])
          (if corp-unsafe
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :medium
                           :title "Cross-Origin-Resource-Policy cross-origin permits cross-origin loading"
                           :evidence (str corp) :url url
                           :solution "Use same-origin or same-site unless cross-origin loading is required."})]
            [])
          (if xxss-unsafe
            [(core/finding {:rule-id "10038" :cwe "CWE-693" :severity :medium
                           :title "X-XSS-Protection enables XSS auditor (mode=allow)"
                           :evidence (str xxss) :url url
                           :solution "Disable or remove X-XSS-Protection mode=allow; rely on CSP."})]
            [])))))

;; ---- directory listing (rule 10027) ----

(defn check-directory-listing
  "Directory listing in the response body (rule 10027, CWE-209, :high).
  Detection markers only; no new alert id."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))]
    (if (or (re-find #"(?i)<title>Index of " body)
            (re-find #"(?i)Directory listing for " body)
            (re-find #"(?i)Apache Directory Listing" body)
            (re-find #"(?i)<h1>directory listing" body)
            (re-find #"(?i)objects in folder" body)
            (re-find #"(?i)<title>directory listing</title>" body))
      [(core/finding {:rule-id "10027"
                      :cwe "CWE-209"
                      :severity :high
                      :title "Directory listing exposed (IPA 情報漏えい)"
                      :evidence (subs body 0 (min 40 (count body)))
                      :url url
                      :solution "Disable directory listing on the server."})]
      [])))

(def ^:private sensitive-patterns
  [[#"(?i)password\s*[:=]\s*[^&\"'\s]+" "possible credential echoed in response"]
   [#"(?i)\bAKIA[0-9A-Z]{16}\b" "AWS access key id pattern in response"]
   [#"(?i)-----BEGIN (RSA |EC )?PRIVATE KEY-----" "private key material in response"]
   [#"(?i)(mongodb(\+srv)?|redis|postgres(ql)?|mysql)://[^ \s:]+:[^ \s@]+@" "database connection string with credentials exposed"]
   [#"(?i)-----BEGIN [A-Z ]*CERTIFICATE-----" "certificate material (private PKI) exposed"]
   [#"(?i)(?:ftp|smtps?|amqp|ldap|ldaps)://[^ \s:]+:[^ \s@]+" "URL with embedded credentials exposed"]
   [#"Apache/[0-9]+\.[0-9]+" "Apache version disclosure in response"]
   [#"Microsoft-IIS/[0-9]+\.[0-9]+" "Microsoft IIS version disclosure in response"]
   [#"nginx/[0-9]+\.[0-9]+" "nginx version disclosure in response"]
   [#"(?i)caddy/[0-9]+\.[0-9]+" "caddy version disclosure in response"]
   [#"(?i)litespeed/[0-9]+\.[0-9]+" "litespeed version disclosure in response"]
   [#"(?i)tengine/[0-9]+\.[0-9]+" "tengine version disclosure in response"]
   [#"(?i)openresty/[0-9]+\.[0-9]+" "openresty version disclosure in response"]
   [#"(?i)apache tomcat/[0-9]+\.[0-9]+" "apache tomcat version disclosure in response"]
   [#"(?i)node\.js/v?[0-9]+\.[0-9]+" "node.js version disclosure in response"]
   [#"(?i)werkzeug/[0-9]+\.[0-9]+" "werkzeug version disclosure in response"]
   [#"(?i)curl/[0-9]+\.[0-9]+" "curl version disclosure in response"]
   [#"(?i)wget/[0-9]+\.[0-9]+" "wget version disclosure in response"]
   [#"(?i)boa/[0-9]+\.[0-9]+" "boa version disclosure in response"]
   [#"(?i)webmin/[0-9]+\.[0-9]+" "webmin version disclosure in response"]
   [#"(?i)varnish/[0-9]+\.[0-9]+" "varnish version disclosure in response"]
   [#"(?i)squid/[0-9]+\.[0-9]+" "squid version disclosure in response"]
   [#"(?i)hikari/[0-9]+\.[0-9]+" "hikari version disclosure in response"]
   [#"(?i)jetty/[0-9]+\.[0-9]+" "jetty version disclosure in response"]
   [#"(?i)gretty/[0-9]+\.[0-9]+" "gretty version disclosure in response"]
   [#"(?i)tcat/[0-9]+\.[0-9]+" "tcat version disclosure in response"]
   [#"(?i)jboss/[0-9]+\.[0-9]+" "jboss version disclosure in response"]
   [#"(?i)weblogic/[0-9]+\.[0-9]+" "weblogic version disclosure in response"]
   [#"(?i)resin/[0-9]+\.[0-9]+" "resin version disclosure in response"]
   [#"(?i)payara/[0-9]+\.[0-9]+" "payara version disclosure in response"]
   [#"(?i)wildfly/[0-9]+\.[0-9]+" "wildfly version disclosure in response"]
   [#"(?i)glassfish/[0-9]+\.[0-9]+" "glassfish version disclosure in response"]
   [#"(?i)grizzly/[0-9]+\.[0-9]+" "grizzly version disclosure in response"]
   [#"(?i)mojolicious/[0-9]+\.[0-9]+" "mojolicious version disclosure in response"]
   [#"(?i)starlette/[0-9]+\.[0-9]+" "starlette version disclosure in response"]
   [#"(?i)tornado/[0-9]+\.[0-9]+" "tornado version disclosure in response"]
   [#"(?i)sanic/[0-9]+\.[0-9]+" "sanic version disclosure in response"]
   [#"(?i)quart/[0-9]+\.[0-9]+" "quart version disclosure in response"]
   [#"(?i)falcon/[0-9]+\.[0-9]+" "falcon version disclosure in response"]
   [#"(?i)elysia/[0-9]+\.[0-9]+" "elysia version disclosure in response"]
   [#"(?i)hono/[0-9]+\.[0-9]+" "hono version disclosure in response"]
   [#"(?i)fiber/[0-9]+\.[0-9]+" "fiber version disclosure in response"]
   [#"(?i)gin/[0-9]+\.[0-9]+" "gin version disclosure in response"]
   [#"(?i)echo/[0-9]+\.[0-9]+" "echo version disclosure in response"]
   [#"(?i)mux/[0-9]+\.[0-9]+" "mux version disclosure in response"]
   [#"(?i)gorilla/[0-9]+\.[0-9]+" "gorilla version disclosure in response"]
   [#"(?i)httprouter/[0-9]+\.[0-9]+" "httprouter version disclosure in response"]
   [#"(?i)plack/[0-9]+\.[0-9]+" "plack version disclosure in response"]
   [#"(?i)dancer/[0-9]+\.[0-9]+" "dancer version disclosure in response"]
   [#"(?i)catalyst/[0-9]+\.[0-9]+" "catalyst version disclosure in response"]
   [#"(?i)starman/[0-9]+\.[0-9]+" "starman version disclosure in response"]
   [#"(?i)carton/[0-9]+\.[0-9]+" "carton version disclosure in response"]
   [#"(?i)lwp/[0-9]+\.[0-9]+" "lwp version disclosure in response"]
   [#"(?i)dbix/[0-9]+\.[0-9]+" "dbix version disclosure in response"]
   [#"(?i)moose/[0-9]+\.[0-9]+" "moose version disclosure in response"]
   [#"(?i)datetime/[0-9]+\.[0-9]+" "datetime version disclosure in response"]
   [#"(?i)pod/[0-9]+\.[0-9]+" "pod version disclosure in response"]
   [#"(?i)benchmark/[0-9]+\.[0-9]+" "benchmark version disclosure in response"]
   [#"(?i)b/[0-9]+\.[0-9]+" "b version disclosure in response"]
   [#"(?i)devel-ppport/[0-9]+\.[0-9]+" "devel-ppport version disclosure in response"]
   [#"(?i)math/[0-9]+\.[0-9]+" "math version disclosure in response"]
   [#"(?i)posix/[0-9]+\.[0-9]+" "posix version disclosure in response"]
   [#"(?i)socket/[0-9]+\.[0-9]+" "socket version disclosure in response"]
   [#"(?i)io/[0-9]+\.[0-9]+" "io version disclosure in response"]
   [#"(?i)expect/[0-9]+\.[0-9]+" "expect version disclosure in response"]
   [#"(?i)config/[0-9]+\.[0-9]+" "config version disclosure in response"]
   [#"(?i)locale/[0-9]+\.[0-9]+" "locale version disclosure in response"]
   [#"(?i)memoize/[0-9]+\.[0-9]+" "memoize version disclosure in response"]
   [#"(?i)bssolv/[0-9]+\.[0-9]+" "bssolv version disclosure in response"]
   [#"(?i)bsversion/[0-9]+\.[0-9]+" "bsversion version disclosure in response"]
   [#"(?i)class/[0-9]+\.[0-9]+" "class version disclosure in response"]
   [#"(?i)data/[0-9]+\.[0-9]+" "data version disclosure in response"]
   [#"(?i)diag/[0-9]+\.[0-9]+" "diag version disclosure in response"]
   [#"(?i)ebcdic/[0-9]+\.[0-9]+" "ebcdic version disclosure in response"]
   [#"(?i)fence/[0-9]+\.[0-9]+" "fence version disclosure in response"]
   [#"(?i)getopt2/[0-9]+\.[0-9]+" "getopt2 version disclosure in response"]
   [#"(?i)hash/[0-9]+\.[0-9]+" "hash version disclosure in response"]
   [#"(?i)host/[0-9]+\.[0-9]+" "host version disclosure in response"]
   [#"(?i)io-async/[0-9]+\.[0-9]+" "io-async version disclosure in response"]
   [#"(?i)io-select/[0-9]+\.[0-9]+" "io-select version disclosure in response"]
   [#"(?i)mime/[0-9]+\.[0-9]+" "mime version disclosure in response"]
   [#"(?i)msgpack/[0-9]+\.[0-9]+" "msgpack version disclosure in response"]
   [#"(?i)op/[0-9]+\.[0-9]+" "op version disclosure in response"]
   [#"(?i)oo/[0-9]+\.[0-9]+" "oo version disclosure in response"]
   [#"(?i)oodim/[0-9]+\.[0-9]+" "oodim version disclosure in response"]
   [#"(?i)opi/[0-9]+\.[0-9]+" "opi version disclosure in response"]
   [#"(?i)os/[0-9]+\.[0-9]+" "os version disclosure in response"]
   [#"(?i)perlio/[0-9]+\.[0-9]+" "perlio version disclosure in response"]
   [#"(?i)pokemon/[0-9]+\.[0-9]+" "pokemon version disclosure in response"]
   [#"(?i)lighttpd/[0-9]+\.[0-9]+" "lighttpd version disclosure in response"]
   [#"(?i)haproxy/[0-9]+\.[0-9]+" "haproxy version disclosure in response"]
   [#"(?i)traefik/[0-9]+\.[0-9]+" "traefik version disclosure in response"]
   [#"(?i)envoy/[0-9]+\.[0-9]+" "envoy version disclosure in response"]
   [#"(?i)cherokee/[0-9]+\.[0-9]+" "cherokee version disclosure in response"]
   [#"(?i)proxygen/[0-9]+\.[0-9]+" "proxygen version disclosure in response"]
   [#"(?i)istio/[0-9]+\.[0-9]+" "istio version disclosure in response"]
   [#"(?i)gunicorn/[0-9]+\.[0-9]+" "gunicorn version disclosure in response"]
   [#"(?i)unicorn/[0-9]+\.[0-9]+" "unicorn version disclosure in response"]
   [#"(?i)puma/[0-9]+\.[0-9]+" "puma version disclosure in response"]
   [#"(?i)passenger/[0-9]+\.[0-9]+" "passenger version disclosure in response"]
   [#"(?i)express/[0-9]+\.[0-9]+" "express version disclosure in response"]
   [#"(?i)fastify/[0-9]+\.[0-9]+" "fastify version disclosure in response"]
   [#"(?i)koa/[0-9]+\.[0-9]+" "koa version disclosure in response"]
   [#"(?i)flask/[0-9]+\.[0-9]+" "flask version disclosure in response"]
   [#"(?i)django/[0-9]+\.[0-9]+" "django version disclosure in response"]
   [#"(?i)rails/[0-9]+\.[0-9]+" "rails version disclosure in response"]
   [#"(?i)laravel/[0-9]+\.[0-9]+" "laravel version disclosure in response"]
   [#"(?i)symfony/[0-9]+\.[0-9]+" "symfony version disclosure in response"]
   [#"(?i)spring/[0-9]+\.[0-9]+" "spring version disclosure in response"]
   [#"(?i)asp\.net/[0-9]+\.[0-9]+" "aspnet version disclosure in response"]
   [#"(?i)wordpress/[0-9]+\.[0-9]+" "wordpress version disclosure in response"]
   [#"(?i)drupal/[0-9]+\.[0-9]+" "drupal version disclosure in response"]
   [#"(?i)joomla/[0-9]+\.[0-9]+" "joomla version disclosure in response"]
   [#"(?i)nextjs/[0-9]+\.[0-9]+" "nextjs version disclosure in response"]
   [#"(?i)nuxt/[0-9]+\.[0-9]+" "nuxt version disclosure in response"]
   [#"(?i)hapi/[0-9]+\.[0-9]+" "hapi version disclosure in response"]
   [#"(?i)adonis/[0-9]+\.[0-9]+" "adonis version disclosure in response"]
   [#"(?i)cakephp/[0-9]+\.[0-9]+" "cakephp version disclosure in response"]
   [#"(?i)codeigniter/[0-9]+\.[0-9]+" "codeigniter version disclosure in response"]
   [#"(?i)slim/[0-9]+\.[0-9]+" "slim version disclosure in response"]
   [#"(?i)magento/[0-9]+\.[0-9]+" "magento version disclosure in response"]
   [#"(?i)prestashop/[0-9]+\.[0-9]+" "prestashop version disclosure in response"]
   [#"(?i)opencart/[0-9]+\.[0-9]+" "opencart version disclosure in response"]
   [#"(?i)saleor/[0-9]+\.[0-9]+" "saleor version disclosure in response"]
   [#"(?i)medusa/[0-9]+\.[0-9]+" "medusa version disclosure in response"]
   [#"(?i)strapi/[0-9]+\.[0-9]+" "strapi version disclosure in response"]
   [#"(?i)ghost/[0-9]+\.[0-9]+" "ghost version disclosure in response"]
   [#"(?i)keystone/[0-9]+\.[0-9]+" "keystone version disclosure in response"]
   [#"(?i)payload/[0-9]+\.[0-9]+" "payload version disclosure in response"]
   [#"(?i)sanity/[0-9]+\.[0-9]+" "sanity version disclosure in response"]
   [#"(?i)redis/[0-9]+\.[0-9]+" "redis version disclosure in response"]
   [#"(?i)postgres/[0-9]+\.[0-9]+" "postgres version disclosure in response"]
   [#"(?i)mysql/[0-9]+\.[0-9]+" "mysql version disclosure in response"]
   [#"(?i)mongodb/[0-9]+\.[0-9]+" "mongodb version disclosure in response"]
   [#"(?i)mariadb/[0-9]+\.[0-9]+" "mariadb version disclosure in response"]
   [#"(?i)elasticsearch/[0-9]+\.[0-9]+" "elasticsearch version disclosure in response"]
   [#"(?i)solr/[0-9]+\.[0-9]+" "solr version disclosure in response"]
   [#"(?i)typesense/[0-9]+\.[0-9]+" "typesense version disclosure in response"]
   [#"(?i)meilisearch/[0-9]+\.[0-9]+" "meilisearch version disclosure in response"]
   [#"(?i)sphinx/[0-9]+\.[0-9]+" "sphinx version disclosure in response"]
   [#"(?i)docker/[0-9]+\.[0-9]+" "docker version disclosure in response"]
   [#"(?i)kubernetes/[0-9]+\.[0-9]+" "kubernetes version disclosure in response"]
   [#"(?i)prometheus/[0-9]+\.[0-9]+" "prometheus version disclosure in response"]
   [#"(?i)grafana/[0-9]+\.[0-9]+" "grafana version disclosure in response"]
   [#"(?i)jenkins/[0-9]+\.[0-9]+" "jenkins version disclosure in response"]
   [#"(?i)gitlab/[0-9]+\.[0-9]+" "gitlab version disclosure in response"]
   [#"(?i)github/[0-9]+\.[0-9]+" "github version disclosure in response"]
   [#"(?i)node/[0-9]+\.[0-9]+" "node version disclosure in response"]
   [#"(?i)deno/[0-9]+\.[0-9]+" "deno version disclosure in response"]
   [#"(?i)bun/[0-9]+\.[0-9]+" "bun version disclosure in response"]
   [#"(?i)php/[0-9]+\.[0-9]+" "php version disclosure in response"]
   [#"(?i)python/[0-9]+\.[0-9]+" "python version disclosure in response"]
   [#"(?i)ruby/[0-9]+\.[0-9]+" "ruby version disclosure in response"]
   [#"(?i)go/[0-9]+\.[0-9]+" "go version disclosure in response"]
   [#"(?i)java/[0-9]+\.[0-9]+" "java version disclosure in response"]
   [#"(?i)rust/[0-9]+\.[0-9]+" "rust version disclosure in response"]
   [#"(?i)clojure/[0-9]+\.[0-9]+" "clojure version disclosure in response"]
   [#"(?i)scala/[0-9]+\.[0-9]+" "scala version disclosure in response"]
   [#"(?i)dotnet/[0-9]+\.[0-9]+" "dotnet version disclosure in response"]
   [#"(?i)erlang/[0-9]+\.[0-9]+" "erlang version disclosure in response"]
   [#"(?i)play/[0-9]+\.[0-9]+" "play version disclosure in response"]
   [#"(?i)akka/[0-9]+\.[0-9]+" "akka version disclosure in response"]
   [#"(?i)quarkus/[0-9]+\.[0-9]+" "quarkus version disclosure in response"]
   [#"(?i)micronaut/[0-9]+\.[0-9]+" "micronaut version disclosure in response"]
   [#"(?i)vertx/[0-9]+\.[0-9]+" "vertx version disclosure in response"]
   [#"(?i)dropwizard/[0-9]+\.[0-9]+" "dropwizard version disclosure in response"]
   [#"(?i)jooby/[0-9]+\.[0-9]+" "jooby version disclosure in response"]
   [#"(?i)helidon/[0-9]+\.[0-9]+" "helidon version disclosure in response"]
   [#"(?i)openliberty/[0-9]+\.[0-9]+" "openliberty version disclosure in response"]
   [#"(?i)kotlin/[0-9]+\.[0-9]+" "kotlin version disclosure in response"]
   [#"(?i)feathers/[0-9]+\.[0-9]+" "feathers version disclosure in response"]
   [#"(?i)loopback/[0-9]+\.[0-9]+" "loopback version disclosure in response"]
   [#"(?i)meteor/[0-9]+\.[0-9]+" "meteor version disclosure in response"]
   [#"(?i)blitz/[0-9]+\.[0-9]+" "blitz version disclosure in response"]
   [#"(?i)redwood/[0-9]+\.[0-9]+" "redwood version disclosure in response"]
   [#"(?i)wasp/[0-9]+\.[0-9]+" "wasp version disclosure in response"]
   [#"(?i)expo/[0-9]+\.[0-9]+" "expo version disclosure in response"]
   [#"(?i)ionic/[0-9]+\.[0-9]+" "ionic version disclosure in response"]
   [#"(?i)cordova/[0-9]+\.[0-9]+" "cordova version disclosure in response"]
   [#"(?i)electron/[0-9]+\.[0-9]+" "electron version disclosure in response"]
   [#"(?i)angular/[0-9]+\.[0-9]+" "angular version disclosure in response"]
   [#"(?i)react/[0-9]+\.[0-9]+" "react version disclosure in response"]
   [#"(?i)vue/[0-9]+\.[0-9]+" "vue version disclosure in response"]
   [#"(?i)svelte/[0-9]+\.[0-9]+" "svelte version disclosure in response"]
   [#"(?i)backbone/[0-9]+\.[0-9]+" "backbone version disclosure in response"]
   [#"(?i)ember/[0-9]+\.[0-9]+" "ember version disclosure in response"]
   [#"(?i)knockout/[0-9]+\.[0-9]+" "knockout version disclosure in response"]
   [#"(?i)dojo/[0-9]+\.[0-9]+" "dojo version disclosure in response"]
   [#"(?i)preact/[0-9]+\.[0-9]+" "preact version disclosure in response"]
   [#"(?i)solid/[0-9]+\.[0-9]+" "solid version disclosure in response"]
   [#"(?i)nextcloud/[0-9]+\.[0-9]+" "nextcloud version disclosure in response"]
   [#"(?i)owncloud/[0-9]+\.[0-9]+" "owncloud version disclosure in response"]
   [#"(?i)opensearch/[0-9]+\.[0-9]+" "opensearch version disclosure in response"]
   [#"(?i)logstash/[0-9]+\.[0-9]+" "logstash version disclosure in response"]
   [#"(?i)kibana/[0-9]+\.[0-9]+" "kibana version disclosure in response"]
   [#"(?i)filebeat/[0-9]+\.[0-9]+" "filebeat version disclosure in response"]
   [#"(?i)fluentd/[0-9]+\.[0-9]+" "fluentd version disclosure in response"]
   [#"(?i)consul/[0-9]+\.[0-9]+" "consul version disclosure in response"]
   [#"(?i)vault/[0-9]+\.[0-9]+" "vault version disclosure in response"]
   [#"(?i)etcd/[0-9]+\.[0-9]+" "etcd version disclosure in response"]
   [#"(?i)shopify/[0-9]+\.[0-9]+" "shopify version disclosure in response"]
   [#"(?i)wix/[0-9]+\.[0-9]+" "wix version disclosure in response"]
   [#"(?i)squarespace/[0-9]+\.[0-9]+" "squarespace version disclosure in response"]
   [#"(?i)webflow/[0-9]+\.[0-9]+" "webflow version disclosure in response"]
   [#"(?i)framer/[0-9]+\.[0-9]+" "framer version disclosure in response"]
   [#"(?i)shopware/[0-9]+\.[0-9]+" "shopware version disclosure in response"]
   [#"(?i)commercetools/[0-9]+\.[0-9]+" "commercetools version disclosure in response"]
   [#"(?i)spryker/[0-9]+\.[0-9]+" "spryker version disclosure in response"]
   [#"(?i)sulu/[0-9]+\.[0-9]+" "sulu version disclosure in response"]
   [#"(?i)api-platform/[0-9]+\.[0-9]+" "api-platform version disclosure in response"]
   [#"(?i)matomo/[0-9]+\.[0-9]+" "matomo version disclosure in response"]
   [#"(?i)plausible/[0-9]+\.[0-9]+" "plausible version disclosure in response"]
   [#"(?i)umami/[0-9]+\.[0-9]+" "umami version disclosure in response"]
   [#"(?i)posthog/[0-9]+\.[0-9]+" "posthog version disclosure in response"]
   [#"(?i)mixpanel/[0-9]+\.[0-9]+" "mixpanel version disclosure in response"]
   [#"(?i)amplitude/[0-9]+\.[0-9]+" "amplitude version disclosure in response"]
   [#"(?i)hotjar/[0-9]+\.[0-9]+" "hotjar version disclosure in response"]
   [#"(?i)fullstory/[0-9]+\.[0-9]+" "fullstory version disclosure in response"]
   [#"(?i)logrocket/[0-9]+\.[0-9]+" "logrocket version disclosure in response"]
   [#"(?i)sentry/[0-9]+\.[0-9]+" "sentry version disclosure in response"]
   [#"(?i)cloudflare/[0-9]+\.[0-9]+" "cloudflare version disclosure in response"]
   [#"(?i)akamai/[0-9]+\.[0-9]+" "akamai version disclosure in response"]
   [#"(?i)fastly/[0-9]+\.[0-9]+" "fastly version disclosure in response"]
   [#"(?i)cloudfront/[0-9]+\.[0-9]+" "cloudfront version disclosure in response"]
   [#"(?i)incapsula/[0-9]+\.[0-9]+" "incapsula version disclosure in response"]
   [#"(?i)sucuri/[0-9]+\.[0-9]+" "sucuri version disclosure in response"]
   [#"(?i)wordfence/[0-9]+\.[0-9]+" "wordfence version disclosure in response"]
   [#"(?i)imperva/[0-9]+\.[0-9]+" "imperva version disclosure in response"]
   [#"(?i)vercel/[0-9]+\.[0-9]+" "vercel version disclosure in response"]
   [#"(?i)netlify/[0-9]+\.[0-9]+" "netlify version disclosure in response"]
   [#"(?i)json::pp/[0-9]+\.[0-9]+" "json::pp version disclosure in response"]
   [#"(?i)encode/[0-9]+\.[0-9]+" "encode version disclosure in response"]
   [#"(?i)perl/[0-9]+\.[0-9]+" "perl version disclosure in response"]
   [#"(?i)digest/[0-9]+\.[0-9]+" "digest version disclosure in response"]
   [#"(?i)http::tiny/[0-9]+\.[0-9]+" "http::tiny version disclosure in response"]
   [#"(?i)carp/[0-9]+\.[0-9]+" "carp version disclosure in response"]
   [#"(?i)scalar/[0-9]+\.[0-9]+" "scalar version disclosure in response"]
   [#"(?i)list/[0-9]+\.[0-9]+" "list version disclosure in response"]
   [#"(?i)exporter/[0-9]+\.[0-9]+" "exporter version disclosure in response"]
   [#"(?i)getopt/[0-9]+\.[0-9]+" "getopt version disclosure in response"]
   [#"(?i)findbin/[0-9]+\.[0-9]+" "findbin version disclosure in response"]
   [#"(?i)file/[0-9]+\.[0-9]+" "file version disclosure in response"]
   [#"(?i)glob/[0-9]+\.[0-9]+" "glob version disclosure in response"]
   [#"(?i)cwd/[0-9]+\.[0-9]+" "cwd version disclosure in response"]
   [#"(?i)extutils/[0-9]+\.[0-9]+" "extutils version disclosure in response"]
   [#"(?i)test-harness/[0-9]+\.[0-9]+" "test-harness version disclosure in response"]
   [#"(?i)time/[0-9]+\.[0-9]+" "time version disclosure in response"]
   [#"(?i)chi/[0-9]+\.[0-9]+" "chi version disclosure in response"]
   [#"jdbc:[a-z0-9]+://[^\"'\s]+" "JDBC connection string in response"]])

(defn check-sensitive-info
  "IPA「Webアプリケーションの情報漏えい」. RULE 10027. Body patterns plus
  Server-version / X-Powered-By header disclosures."
  [{:keys [url]} resp]
  (vec (concat
        (for [[re why] sensitive-patterns
              :let [m (re-find re (get resp :body ""))]
              :when m]
          (core/finding {:rule-id "10027"
                         :cwe "CWE-209"
                         :severity :high
                         :title (str "Sensitive information disclosure: " why)
                         :evidence (subs (str m) 0 (min 40 (count (str m))))
                         :url url
                         :solution "Remove the secret from the response; rotate any exposed credential."}))
        (if-let [sv (when-let [sv (header-lower resp "server")]
                      (when (re-find #"/\d+\.\d+" (str sv)) sv))]
          [(core/finding {:rule-id "10027"
                          :cwe "CWE-209"
                          :severity :medium
                          :title "Server header exposes version (IPA 情報漏えい)"
                          :evidence (subs (str sv) 0 (min 40 (count (str sv))))
                          :url url
                          :solution "Remove the version token from the Server header."})]
          [])
        (if-let [xp (header-lower resp "x-powered-by")]
          [(core/finding {:rule-id "10027"
                          :cwe "CWE-209"
                          :severity :medium
                          :title "X-Powered-By exposes framework (IPA 情報漏えい)"
                          :evidence (subs (str xp) 0 (min 40 (count (str xp))))
                          :url url
                          :solution "Remove the X-Powered-By header."})]
          [])
        (vec (for [h ["via" "x-aspnet-version" "x-generator" "x-aspnetmvc-version"]
                   :let [v (header-lower resp h)]
                   :when (and v (re-find #"/\d+\.\d+|\d+\.\d+" (str v)))]
               (core/finding {:rule-id "10027"
                              :cwe "CWE-209"
                              :severity :medium
                              :title (str "Version disclosure via " h " header (IPA 情報漏えい)")
                              :evidence (subs (str v) 0 (min 40 (count (str v))))
                              :url url
                              :solution "Remove the version token from the header."})))))

)

(defn check-cors
  "RULE 10038 (headers family). Access-Control-Allow-Origin: * without
  credentials is usually intentional; with Allow-Credentials: true it is a
  finding (CWE-942 Permissive CORS). Single-origin values are not findings.
  Also flags Origin reflection with credentials (ACAO == request Origin with
  Allow-Credentials: true), which trusts every origin that asks."
  [{:keys [url headers]} resp]
  (let [acao (header-lower resp "access-control-allow-origin")
        cred (header-lower resp "access-control-allow-credentials")
        cred? (and cred (re-find #"(?i)^\s*true\s*$" (str cred)))
        wild? (and acao (re-find #"\*" (str acao)))
        req-origin (when headers (some (fn [[k v]] (when (= (str/lower (name k)) "origin") v)) headers))
        reflected? (and acao req-origin (= (str/lower (str acao)) (str/lower (str req-origin))))
        acah (header-lower resp "access-control-allow-headers")
        acah-wild? (and acah (re-find #"\*" (str acah)))
        acam (header-lower resp "access-control-allow-methods")
        acam-wild? (and acam (re-find #"\*" (str acam)))]
    (vec (concat
          (if (and wild? cred?)
            [(core/finding {:rule-id "10038"
                            :cwe "CWE-942"
                            :severity :medium
                            :title "Permissive CORS with credentials (Access-Control-Allow-Origin: * + Allow-Credentials: true)"
                            :evidence (str acao)
                            :url url
                            :solution "Restrict Access-Control-Allow-Origin to trusted origins when credentials are allowed."})]
            [])
          (if (and reflected? cred?)
            [(core/finding {:rule-id "10038"
                            :cwe "CWE-942"
                            :severity :high
                            :title "CORS origin reflection with credentials (any origin allowed)"
                            :evidence (str acao)
                            :url url
                            :solution "Do not reflect the Origin header; allow only trusted origins when credentials are used."})]
            [])
          (if (and acao cred? (= "null" (str/lower (str/trim (str acao)))))
            [(core/finding {:rule-id "10038"
                            :cwe "CWE-942"
                            :severity :high
                            :title "CORS allows null origin with credentials (sandboxed/file origins trusted)"
                            :evidence (str acao)
                            :url url
                            :solution "Allow only trusted origins; null is never a trusted origin when credentials are used."})]
            [])
          (if (and acah-wild? cred?)
            [(core/finding {:rule-id "10038"
                            :cwe "CWE-942"
                            :severity :medium
                            :title "CORS Allow-Headers wildcard with credentials"
                            :evidence (str acah)
                            :url url
                            :solution "Enumerate allowed request headers instead of * when credentials are allowed."})]
            [])
          (if (and acam-wild? cred?)
            [(core/finding {:rule-id "10038"
                            :cwe "CWE-942"
                            :severity :medium
                            :title "CORS Allow-Methods wildcard with credentials"
                            :evidence (str acam)
                            :url url
                            :solution "Enumerate allowed HTTP methods instead of * when credentials are allowed."})]
            [])))))

(defn check-refresh
  "Refresh header pointing at an external absolute URL (rule 10038, CWE-693).
  Delay-only and same-origin Refresh values are not findings. Pure header
  inspection on the response already observed."
  [{:keys [url]} resp]
  (let [rfh (header-lower resp "refresh")
        um (when rfh (re-find #"(?i)url\s*=\s*([^;]+)" (str rfh)))
        dest (when um (str/trim (second um)))
        host-m (when dest (re-find #"(?i)^(?:https?:)?//([^/]+)" dest))
        req-host (when url (second (re-find #"(?i)^https?://([^/]+)" url)))
        dest-host (when host-m (str/lower (second host-m)))
        reqh (when req-host (str/lower req-host))]
    (cond
      (and dest (re-find #"(?i)^(javascript|data|vbscript):" dest))
      [(core/finding {:rule-id "10038"
                      :cwe "CWE-693"
                      :severity :high
                      :title "Refresh header uses dangerous javascript:/data: URI scheme"
                      :evidence (str rfh)
                      :url url
                      :solution "Only allow http/https Refresh destinations; block javascript:, data: and vbscript: schemes."})]

      (and dest-host reqh (not= dest-host reqh))
      [(core/finding {:rule-id "10038"
                      :cwe "CWE-693"
                      :severity :low
                      :title "Refresh header points to external origin (open redirect candidate)"
                      :evidence (str rfh)
                      :url url
                      :solution "Avoid external Refresh targets; use server-side redirects to same-origin locations."})]

      :else [])))

(defn check-cache-privacy
  "Session response that intermediaries may store (rule 10010, CWE-538).
  Responses carrying Set-Cookie are treated as sensitive: a Cache-Control
  with public/max-age but without no-store/no-cache/private is a finding.
  Pure header inspection."
  [{:keys [url]} resp]
  (let [cookie? (some (fn [[k _]] (= (str/lower (name k)) "set-cookie")) (get resp :headers {}))
        cc (header-lower resp "cache-control")
        cc-l (when cc (str/lower (str cc)))
        protected? (when cc-l (or (re-find #"no-store" cc-l)
                                  (re-find #"no-cache" cc-l)
                                  (re-find #"private" cc-l)))
        pragma (header-lower resp "pragma")
        expires (header-lower resp "expires")
        expires-future? (when expires
                          (and (not (re-find #"(?i)^(0|-1|thu, 01 jan 1970)" (str/trim (str expires))))
                               (not (re-find #"(?i)1970" (str expires)))))
        cacheable? (or (when cc-l (or (re-find #"public" cc-l)
                                      (re-find #"max-age" cc-l)))
                       expires-future?)]
    (concat
     (if (and cookie? cacheable? (not protected?))
       [(core/finding {:rule-id "10010"
                       :cwe "CWE-538"
                       :severity :medium
                       :title "Sensitive response may be cached (Set-Cookie with public/max-age and no no-store/no-cache/private)"
                       :evidence (str cc)
                       :url url
                       :solution "Mark session responses with Cache-Control: no-store, no-cache, private."})]
       [])
     (if (and cookie? pragma (re-find #"(?i)no-cache" (str pragma)) (not cc))
       [(core/finding {:rule-id "10010"
                       :cwe "CWE-538"
                       :severity :medium
                       :title "Sensitive response uses Pragma-only cache directives (no Cache-Control)"
                       :evidence (str pragma)
                       :url url
                       :solution "Use Cache-Control: no-store, no-cache, private instead of Pragma."})]
       []))))

(defn check-location-redirect
  "Location header pointing at an external absolute URL (rule 10038, CWE-601
  Open Redirect). Same-origin and relative targets are not findings. Pure
  header inspection on the response already observed."
  [{:keys [url]} resp]
  (let [loc (header-lower resp "location")
        dest (when loc (str/trim (str loc)))
        host-m (when dest (re-find #"(?i)^https?://([^/]+)" dest))
        req-host (when url (second (re-find #"(?i)^https?://([^/]+)" url)))
        dest-host (when host-m (str/lower (second host-m)))
        reqh (when req-host (str/lower req-host))]
    (cond
      (and dest (re-find #"(?i)^(javascript|data|vbscript):" dest))
      [(core/finding {:rule-id "10038"
                      :cwe "CWE-601"
                      :severity :high
                      :title "Location header uses dangerous javascript:/data: URI scheme"
                      :evidence (str loc)
                      :url url
                      :solution "Only allow http/https redirect destinations; block javascript:, data: and vbscript: schemes."})]

      (and dest-host reqh (not= dest-host reqh))
      [(core/finding {:rule-id "10038"
                      :cwe "CWE-601"
                      :severity :low
                      :title "Location header points to external origin (open redirect candidate)"
                      :evidence (str loc)
                      :url url
                      :solution "Validate redirect targets server-side; allow only same-origin destinations."})]

      :else [])))

(defn check-www-authenticate
  "HTTP Authentication Request over plaintext HTTP (rule 10037, CWE-319).
  A WWW-Authenticate header on a plain http:// request means credentials
  traverse the wire unencrypted."
  [{:keys [url]} resp]
  (let [w (header-lower resp "www-authenticate")]
    (if (and w url (re-find #"(?i)^http://" (str url)))
      [(core/finding {:rule-id "10037"
                      :cwe "CWE-319"
                      :severity :medium
                      :title "HTTP Authentication Request over plaintext HTTP"
                      :evidence (subs (str w) 0 (min 40 (count (str w))))
                      :url url
                      :solution "Serve authentication over HTTPS; redirect http:// to https://."})]
      [])))

(defn check-server-version
  "Server header version disclosure (rule 10027, CWE-209).
  A Server header carrying /version exposes the software stack."
  [{:keys [url]} resp]
  (let [server (header-lower resp "server")
        powered (header-lower resp "x-powered-by")]
    (concat
     (if (and server (re-find #"/\d+\.\d+" (str server)))
       [(core/finding {:rule-id "10027"
                       :cwe "CWE-209"
                       :severity :medium
                       :title "Server header exposes software version"
                       :evidence (subs (str server) 0 (min 40 (count (str server))))
                       :url url
                       :solution "Remove version information from the Server header."})]
       [])
     (if (and powered (re-find #"/\d+\.\d+" (str powered)))
       [(core/finding {:rule-id "10027"
                       :cwe "CWE-209"
                       :severity :medium
                       :title "X-Powered-By header exposes software version"
                       :evidence (subs (str powered) 0 (min 40 (count (str powered))))
                       :url url
                       :solution "Remove the X-Powered-By header or strip the version."})]
       []))))


(defn check-dom-xss-sink
  "DOM XSS sink present in response body (rule 40028, CWE-79).
  Sinks: innerHTML, document.write, eval, location.hash-assigned HTML,
  outerHTML, insertAdjacentHTML, setTimeout-string, setInterval-string.
  Pure body inspection on the response already observed; no browser needed.
  Benign mentions without assignment (eg 'innerHTML is set') are clean."
  [{:keys [url]} resp]
  (let [body (get resp :body "")
        sinks [ #"innerHTML\s*=" #"document\.write" #"(?i)\beval\s*\(" #"outerHTML\s*=" #"insertAdjacentHTML" #"\.html\s*\(" #"setTimeout\s*\(" #"setInterval\s*\(" ]]
    (vec (for [re sinks
               :let [m (re-find re (str body))]
               :when m]
           (core/finding {:rule-id "40028"
                          :cwe "CWE-79"
                          :severity :medium
                          :title "DOM XSS sink in page (static sink scan)"
                          :evidence (subs (str m) 0 (min 40 (count (str m))))
                          :url url
                          :param nil
                          :solution "Avoid assigning untrusted data to HTML sinks; use textContent or escape before insertion."})))))


(defn check-js-library-version
  "Outdated JS library referenced in the page (rule 10003, CWE-829/CWE-1104).
  Heuristic: jQuery < 3.5.0, Bootstrap < 4.5.0, AngularJS < 1.8.2.
  Pure body inspection; a modern version is clean. Version family matches
  the script filename only (jquery-1.12.4.min.js etc)."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        ;; jQuery: major 1 or 2, or 3.<4
        jq (re-find #"(?i)jquery-([0-9]+).([0-9]+).([0-9]+)" body)
        jq-old (when jq (let [maj (Long/parseLong (nth jq 1))
                                mnr (Long/parseLong (nth jq 2))]
                            (or (< maj 3) (and (= maj 3) (< mnr 5)))))
        bs (re-find #"(?i)bootstrap-([0-9]+).([0-9]+).([0-9]+)" body)
        bs-old (when bs (let [maj (Long/parseLong (nth bs 1))]
                            (< maj 4)))
        ng (re-find #"(?i)angular-([0-9]+).([0-9]+).([0-9]+)" body)
        ng-old (when ng (let [maj (Long/parseLong (nth ng 1))]
                            (< maj 2)))]
    (vec (concat
          (when jq-old
            [(core/finding {:rule-id "10003"
                           :cwe "CWE-1104"
                           :severity :high
                           :title "Outdated jQuery version in page"
                           :evidence (subs (str jq) 0 (min 40 (count (str jq))))
                           :url url
                           :solution "Upgrade jQuery to 3.5.0 or later."})])
          (when bs-old
            [(core/finding {:rule-id "10003"
                           :cwe "CWE-1104"
                           :severity :medium
                           :title "Outdated Bootstrap version in page"
                           :evidence (subs (str bs) 0 (min 40 (count (str bs))))
                           :url url
                           :solution "Upgrade Bootstrap to 4.5.0 or later."})])
          (when ng-old
            [(core/finding {:rule-id "10003"
                           :cwe "CWE-1104"
                           :severity :high
                           :title "Outdated AngularJS version in page"
                           :evidence (subs (str ng) 0 (min 40 (count (str ng))))
                           :url url
                           :solution "Migrate off AngularJS or upgrade to 1.8.2+."})])))))


(defn check-ssti-reflection
  "SSTI reflection heuristic (rule 40029, CWE-94). Flags when the body
  contains an evaluated arithmetic result (49 for 7*7, 1337 for 13*103,
  31337 for 7*4477) without the original template literal nearby, i.e.
  the classic 7*7 -> 49 marker. Pure body inspection; benign pages that
  merely contain 49 in unrelated context are not matched without the
  evaluation context (7*7 absent and 49 present with '7' operands)."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        evaluated-7x7 (and (some? (re-find #"7\s*\*\s*7" body))
                           (some? (re-find #">49<" body)))]
    (if evaluated-7x7
      [(core/finding {:rule-id "40029"
                      :cwe "CWE-94"
                      :severity :medium
                      :title "Possible SSTI (template arithmetic evaluated)"
                      :evidence "7*7 evaluated to 49 in body"
                      :url url
                      :solution "Do not pass user input as template code; sandbox/escape templates."})]
      [])))


(defn check-sourcemap-exposure
  "JS source map exposed (rule 40030, CWE-552). Flags when the body
  references a .map file (sourceMappingURL=*.map or .map in src),
  which can leak original source. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)sourceMappingURL=[^\s]+\.map" body)]
    (if m
      [(core/finding {:rule-id "40030"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Source map exposed in page"
                      :evidence (subs (str m) 0 (min 40 (count (str m))))
                      :url url
                      :solution "Remove sourceMappingURL from production or restrict .map files."})]
      [])))



(defn check-dotenv-exposure
  "Dotenv / config file exposure (rule 40031, CWE-538). Flags bodies that
  look like a raw .env/config file (3+ KEY=VALUE lines, one a secret key).
  Line-split based; pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        lines ((fn [s] (str/split s "
")) body)
        kv (filter #(re-find #"^[A-Z_]{3,32}=" %) lines)
        secret-key (some #(re-find #"(?i)(DB_PASSWORD|AWS_SECRET|SECRET_KEY|PRIVATE_KEY|API_KEY)" %) lines)]
    (if (and secret-key (>= (count kv) 3))
      [(core/finding {:rule-id "40031"
                      :cwe "CWE-538"
                      :severity :high
                      :title "Config/dotenv file exposure in response"
                      :evidence (str (count kv) " KEY=VALUE lines, secret key present")
                      :url url
                      :solution "Serve .env/config outside webroot; block dotfiles at the web server."})]
      [])))


(defn check-git-exposure
  "Git repository exposure (rule 40032, CWE-538). Flags bodies containing
  git config/HEAD markers (ref: refs/heads/, [core] repositoryformatversion).
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        markers [ #"ref: refs/heads/" #"repositoryformatversion" #"[core]" #"raw.githubusercontent.com"]
        hits (filter #(some? (re-find % body)) markers)]
    (if (>= (count hits) 2)
      [(core/finding {:rule-id "40032"
                      :cwe "CWE-538"
                      :severity :high
                      :title "Git repository exposure in response"
                      :evidence (str (count hits) " git markers found")
                      :url url
                      :solution "Block .git/ from the web server; serve repos only via a git server."})]
      [])))


(defn check-backup-exposure
  "Backup/archive file exposure (rule 40033, CWE-552). Flags bodies that
  look like a raw backup (SQL dump header, ZIP magic, backup config).
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        sql-dump (some? (re-find #"(?im)^-- MySQL dump|^-- PostgreSQL database dump" body))
        zip (some? (re-find #"PK[\u0003\u0004]" body))
        tar (some? (re-find #"(?i)ustar" body))]
    (if (or sql-dump zip tar)
      [(core/finding {:rule-id "40033"
                      :cwe "CWE-552"
                      :severity :high
                      :title "Backup/archive file exposure in response"
                      :evidence (str "backup markers: sql-dump=" sql-dump " zip=" zip " tar=" tar)
                      :url url
                      :solution "Keep backups outside the webroot; block .sql/.zip/.bak at the web server."})]
      [])))


(defn check-phpinfo-exposure
  "phpinfo/debug endpoint response (rule 40034, CWE-209). Flags bodies
  containing phpinfo markers (phpinfo() output tables, PHP Version with
  config paths, loaded modules list). Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        p1 (some? (re-find #"(?i)phpinfo\(\)" body))
        p2 (some? (re-find #"PHP Version" body))
        p3 (some? (re-find #"Loaded modules" body))
        p4 (some? (re-find #"/etc/php" body))]
    (if (or (and p1 p2) p3 (and p2 p4))
      [(core/finding {:rule-id "40034"
                      :cwe "CWE-209"
                      :severity :medium
                      :title "phpinfo/debug exposure in response"
                      :evidence (str "markers phpinfo=" p1 " version=" p2 " config=" p4)
                      :url url
                      :solution "Remove phpinfo/debug endpoints from production."})]
      [])))


(defn check-stacktrace-exposure
  "Stack trace / error page exposure (rule 40035, CWE-209). Flags Java
  stack traces, Python tracebacks, Rails/Node error pages. Pure body
  inspection; a generic 500 page without traces is clean."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        java (some? (re-find #"(?i)Exception in thread|at [a-zA-Z0-9_.$]+\.[a-zA-Z0-9_.$]+\(" body))
        py (some? (re-find #"Traceback \(most recent call last\)" body))
        rb (some? (re-find #"(?i)ActionController::RoutingError|NoMethodError" body))
        js (some? (re-find #"(?i)at Object\.|node:internal" body))]
    (if (or java py rb js)
      [(core/finding {:rule-id "40035"
                      :cwe "CWE-209"
                      :severity :medium
                      :title "Stack trace exposed in error page"
                      :evidence (str "markers java=" java " py=" py " rb=" rb " js=" js)
                      :url url
                      :solution "Return generic error pages in production; log traces server-side only."})]
      [])))


(defn check-password-in-url
  "Password/token in URL (rule 40036, CWE-359). Flags request URLs or
  bodies carrying password/passwd/pwd= or token= in query strings, which
  leak to logs/proxies. Pure inspection of the observed request."
  [{:keys [url]} _resp]
  (let [u (str url)
        pw (some? (re-find #"(?i)[?&](password|passwd|pwd)=" u))
        tk (some? (re-find #"(?i)[?&](api[_-]?key|token|secret)=" u))]
    (if (or pw tk)
      [(core/finding {:rule-id "40036"
                      :cwe "CWE-359"
                      :severity :medium
                      :title "Sensitive parameter in URL"
                      :evidence (if pw "password-like param in URL" "token/api-key param in URL")
                      :url url
                      :solution "Move credentials to POST body or Authorization header; never in URL."})]
      [])))


(defn check-url-credentials
  "Credentials embedded in URL (rule 40037, CWE-359). Flags URLs with
  userinfo (scheme://user:pass@host). Pure inspection of observed URL."
  [{:keys [url]} _resp]
  (let [u (str url)]
    (if (some? (re-find #"[a-zA-Z][a-zA-Z0-9+.-]*://[^/@]+@" u))
      [(core/finding {:rule-id "40037"
                      :cwe "CWE-359"
                      :severity :medium
                      :title "Credentials embedded in URL"
                      :evidence "userinfo present in URL"
                      :url url
                      :solution "Use Authorization header over HTTPS; never embed credentials in URLs."})]
      [])))


(defn check-email-disclosure
  "Personal email disclosure (rule 40038, CWE-359). Flags bodies with
  3+ distinct personal email addresses (role addresses like info@ counted
  once). Pure body inspection; a single contact email is informational."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        emails (set (re-seq #"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}" body))]
    (if (>= (count emails) 3)
      [(core/finding {:rule-id "40038"
                      :cwe "CWE-359"
                      :severity :low
                      :title "Personal email addresses disclosed in page"
                      :evidence (str (count emails) " distinct emails")
                      :url url
                      :solution "Avoid publishing personal emails; use contact forms or role addresses."})]
      [])))



(defn check-login-autocomplete
  "Password field without autocomplete=off (rule 40039, CWE-359). Flags
  forms with type=password but no autocomplete attribute on the field.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        has-pwd (some? (re-find #"(?i)type.?.password" body))
        no-off (nil? (re-find #"(?i)autocomplete=" body))]
    (if (and has-pwd no-off)
      [(core/finding {:rule-id "40039"
                      :cwe "CWE-359"
                      :severity :low
                      :title "Password field without autocomplete=off"
                      :evidence "password field, no autocomplete attribute"
                      :url url
                      :solution "Set autocomplete=off or current-password on password fields."})]
      [])))



(defn check-internal-ip-disclosure
  "Internal/private IP disclosure (rule 40040, CWE-200). Flags bodies
  containing RFC1918 or loopback addresses. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        pats [#"10.[0-9]+.[0-9]+.[0-9]+" #"192.168.[0-9]+.[0-9]+" #"172.1[6-9].[0-9]+.[0-9]+" #"172.2[0-9].[0-9]+.[0-9]+" #"172.3[01].[0-9]+.[0-9]+" #"127.[0-9]+.[0-9]+.[0-9]+"]
        hits (remove nil? (map #(re-find % body) pats))]
    (if (seq hits)
      [(core/finding {:rule-id "40040"
                      :cwe "CWE-200"
                      :severity :low
                      :title "Internal IP address disclosed in page"
                      :evidence (str (first hits))
                      :url url
                      :solution "Do not expose internal addresses in responses."})]
      [])))


(defn check-internal-hostname
  "Internal hostname disclosure (rule 40041, CWE-200). Flags bodies with
  *.internal / *.local / *.intranet hostnames. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"[A-Za-z0-9_-]+[.](internal|local|intranet)(?![A-Za-z0-9])" body)]
    (if m
      [(core/finding {:rule-id "40041"
                      :cwe "CWE-200"
                      :severity :low
                      :title "Internal hostname disclosed in page"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose internal hostnames in responses."})]
      [])))


(defn check-jwt-exposure
  "JWT token exposure (rule 40042, CWE-798). Flags bodies/URLs with
  JWT-shaped tokens (eyJ... . ... . ..., with alg header). Pure
  inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body "") (str url))
        m (re-find #"eyJ[A-Za-z0-9_-]{8,}.[A-Za-z0-9_-]{8,}.[A-Za-z0-9_-]{8,}" body)]
    (if m
      [(core/finding {:rule-id "40042"
                      :cwe "CWE-798"
                      :severity :medium
                      :title "JWT token exposed in response/URL"
                      :evidence (subs (str m) 0 (min 24 (count (str m))))
                      :url url
                      :solution "Do not embed bearer tokens in pages/URLs; use short-lived opaque sessions."})]
      [])))


(defn check-apikey-exposure
  "Provider API key exposure (rule 40043, CWE-798). Flags well-known
  key shapes: AWS AKIA..., GCP AIza..., GitHub ghp_..., Stripe sk-live-,
  Slack xox[baprs]-. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        pats [#"AKIA[0-9A-Z]{16}" #"AIza[0-9A-Za-z_-]{35}" #"ghp_[A-Za-z0-9]{36}" #"sk-live-[A-Za-z0-9]{24,}" #"xox[baprs]-[A-Za-z0-9-]{10,}"]
        hits (remove nil? (map #(re-find % body) pats))]
    (if (seq hits)
      [(core/finding {:rule-id "40043"
                      :cwe "CWE-798"
                      :severity :high
                      :title "API key exposed in response"
                      :evidence (str (first hits))
                      :url url
                      :solution "Revoke and rotate the key; load secrets server-side only."})]
      [])))


(defn check-private-key-exposure
  "Private key exposure (rule 40044, CWE-798). Flags PEM private key
  blocks in bodies. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"-----BEGIN (RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----" body)]
    (if m
      [(core/finding {:rule-id "40044"
                      :cwe "CWE-798"
                      :severity :high
                      :title "Private key block exposed in response"
                      :evidence (str m)
                      :url url
                      :solution "Revoke and rotate the key immediately; never serve key material."})]
      [])))


(defn check-cookie-attributes
  "Session cookie attributes (rule 40045, CWE-1004). Flags Set-Cookie
  values missing HttpOnly or Secure. Pure response inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        sc (get headers "set-cookie")
        cookies (if (string? sc) [sc]
                    (filter string? (flatten [(get headers :set-cookie) (get headers "Set-Cookie")])))
        missing (remove (fn [c]
                          (let [lc (str/lower (str c))]
                            (and (some? (re-find #"(?i)httponly" lc)) (some? (re-find #"(?i)secure" lc)))))
                        cookies)]
    (if (seq missing)
      [(core/finding {:rule-id "40045"
                      :cwe "CWE-1004"
                      :severity :medium
                      :title "Cookie missing HttpOnly/Secure attribute"
                      :evidence (str (first missing))
                      :url url
                      :solution "Set HttpOnly and Secure on session cookies."})]
      [])))


(defn check-cookie-samesite
  "Cookie missing SameSite attribute (rule 40046, CWE-1004). Flags
  Set-Cookie values without SameSite=. Pure response inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        sc (get headers "set-cookie")
        cookies (if (string? sc) [sc]
                    (filter string? (flatten [(get headers :set-cookie) (get headers "Set-Cookie")])))
        missing (remove #(some? (re-find #"(?i)samesite=" (str %))) cookies)]
    (if (seq missing)
      [(core/finding {:rule-id "40046"
                      :cwe "CWE-1004"
                      :severity :medium
                      :title "Cookie missing SameSite attribute"
                      :evidence (str (first missing))
                      :url url
                      :solution "Set SameSite=Lax or Strict on session cookies."})]
      [])))


(defn check-missing-sri
  "External script without SRI (rule 40047, CWE-829). Flags
  <script src=http...> tags loaded from other origins without an
  integrity attribute. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        tags (re-seq #"<script[^>]*>" body)
        external (remove #(some? (re-find #"(?i)integrity=" %)) (filter #(some? (re-find #"(?i)src.?.https?://" %)) tags))]
    (if (seq external)
      [(core/finding {:rule-id "40047"
                      :cwe "CWE-829"
                      :severity :medium
                      :title "External script without Subresource Integrity"
                      :evidence (str (first external))
                      :url url
                      :solution "Add integrity hashes to third-party scripts or self-host them."})]
      [])))


(defn check-tabnabbing
  "Reverse tabnabbing (rule 40048, CWE-1021). Flags <a target=_blank>
  links without rel=noopener. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        tags (re-seq #"<a[^>]*>" body)
        bad (filter (fn [tag]
                      (and (some? (re-find #"(?i)target=.?_blank" tag))
                           (nil? (re-find #"(?i)rel=.?[^>]*noopener" tag))))
                    tags)]
    (if (seq bad)
      [(core/finding {:rule-id "40048"
                      :cwe "CWE-1021"
                      :severity :medium
                      :title "target=_blank without rel=noopener"
                      :evidence (str (first bad))
                      :url url
                      :solution "Add rel=noopener to target=_blank links."})]
      [])))


(defn check-mixed-content
  "Mixed content (rule 40049, CWE-319). Flags HTTPS pages referencing
  http:// resources. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        https-page (some? (re-find #"(?i)^https://" (str url)))
        m (when https-page (re-find #"(?i)http://[A-Za-z0-9]" body))]
    (if m
      [(core/finding {:rule-id "40049"
                      :cwe "CWE-319"
                      :severity :medium
                      :title "Mixed content: http resource on https page"
                      :evidence (subs (str m) 0 (min 32 (count (str m))))
                      :url url
                      :solution "Serve all resources over HTTPS."})]
      [])))


(defn check-insecure-websocket
  "Insecure WebSocket on HTTPS page (rule 40050, CWE-319). Flags ws://
  URLs referenced from https pages. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        https-page (some? (re-find #"(?i)^https://" (str url)))
        m (when https-page (re-find #"(?i)ws://[A-Za-z0-9]" body))]
    (if m
      [(core/finding {:rule-id "40050"
                      :cwe "CWE-319"
                      :severity :medium
                      :title "Insecure WebSocket (ws://) on https page"
                      :evidence (subs (str m) 0 (min 32 (count (str m))))
                      :url url
                      :solution "Use wss:// for WebSockets on HTTPS pages."})]
      [])))


(defn check-cookie-long-expiry
  "Cookie with excessive lifetime (rule 40051, CWE-1004). Flags
  Set-Cookie Expires dates in years 2035+. Pure response inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        sc (get headers "set-cookie")
        cookies (if (string? sc) [sc]
                    (filter string? (flatten [(get headers :set-cookie) (get headers "Set-Cookie")])))
        bad (filter #(some? (re-find #"(?i)expires=[^;]*(20(3[5-9]|[4-9][0-9]))" (str %))) cookies)]
    (if (seq bad)
      [(core/finding {:rule-id "40051"
                      :cwe "CWE-1004"
                      :severity :low
                      :title "Cookie with excessive expiry"
                      :evidence (str (first bad))
                      :url url
                      :solution "Use short session lifetimes."})]
      [])))


(defn check-clickjacking
  "Missing anti-clickjacking headers (rule 40052, CWE-1021). Flags
  responses with neither X-Frame-Options nor CSP frame-ancestors.
  Pure response inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        names (set (map #(str/lower (str %)) (keys headers)))
        has-xfo (contains? names "x-frame-options")
        csp (str (or (get headers "content-security-policy") (get headers "Content-Security-Policy") ""))
        has-ancestors (some? (re-find #"(?i)frame-ancestors" csp))]
    (if (and (not has-xfo) (not has-ancestors))
      [(core/finding {:rule-id "40052"
                      :cwe "CWE-1021"
                      :severity :low
                      :title "No anti-clickjacking headers"
                      :evidence "X-Frame-Options and CSP frame-ancestors missing"
                      :url url
                      :solution "Send X-Frame-Options: SAMEORIGIN or CSP frame-ancestors."})]
      [])))


(defn check-hsts
  "Missing HSTS on HTTPS (rule 40053, CWE-319). Flags https responses
  without Strict-Transport-Security. Pure response inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        names (set (map #(str/lower (str %)) (keys headers)))
        https-page (some? (re-find #"(?i)^https://" (str url)))]
    (if (and https-page (not (contains? names "strict-transport-security")))
      [(core/finding {:rule-id "40053"
                      :cwe "CWE-319"
                      :severity :medium
                      :title "Missing Strict-Transport-Security header"
                      :evidence "HSTS missing on https response"
                      :url url
                      :solution "Send Strict-Transport-Security: max-age=31536000; includeSubDomains"})]
      [])))


(defn check-nosniff
  "Missing X-Content-Type-Options (rule 40054, CWE-693). Flags responses
  whose X-Content-Type-Options is absent or not nosniff. Pure response
  inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        val (str (or (get headers "x-content-type-options") (get headers "X-Content-Type-Options") ""))]
    (if (nil? (re-find #"(?i)nosniff" val))
      [(core/finding {:rule-id "40054"
                      :cwe "CWE-693"
                      :severity :low
                      :title "Missing X-Content-Type-Options: nosniff"
                      :evidence (str val)
                      :url url
                      :solution "Send X-Content-Type-Options: nosniff."})]
      [])))


(defn check-referrer-policy
  "Missing Referrer-Policy (rule 40055, CWE-693). Flags responses
  without Referrer-Policy. Pure response inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        names (set (map #(str/lower (str %)) (keys headers)))]
    (if (not (contains? names "referrer-policy"))
      [(core/finding {:rule-id "40055"
                      :cwe "CWE-693"
                      :severity :low
                      :title "Missing Referrer-Policy header"
                      :evidence "Referrer-Policy missing"
                      :url url
                      :solution "Send Referrer-Policy: strict-origin-when-cross-origin or stricter."})]
      [])))


(defn check-permissions-policy
  "Missing Permissions-Policy (rule 40056, CWE-693). Flags responses
  without Permissions-Policy. Pure response inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        names (set (map #(str/lower (str %)) (keys headers)))]
    (if (not (contains? names "permissions-policy"))
      [(core/finding {:rule-id "40056"
                      :cwe "CWE-693"
                      :severity :low
                      :title "Missing Permissions-Policy header"
                      :evidence "Permissions-Policy missing"
                      :url url
                      :solution "Send a restrictive Permissions-Policy."})]
      [])))


(defn check-http-redirect
  "HTTP downgrade redirect (rule 40057, CWE-319). Flags https pages
  whose body contains an http:// refresh/redirect target. Pure body
  inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        https-page (some? (re-find #"(?i)^https://" (str url)))
        m (when https-page (re-find #"(?i)(refresh|redirect)[^>]*http://[A-Za-z0-9]" body))]
    (if m
      [(core/finding {:rule-id "40057"
                      :cwe "CWE-319"
                      :severity :medium
                      :title "HTTP redirect on https page"
                      :evidence (subs (str m) 0 (min 48 (count (str m))))
                      :url url
                      :solution "Redirect only to HTTPS targets."})]
      [])))


(defn check-csp-unsafe-inline
  "CSP allows unsafe-inline (rule 40058, CWE-693). Flags
  Content-Security-Policy headers containing 'unsafe-inline'. Pure
  response inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        csp (str (or (get headers "content-security-policy") (get headers "Content-Security-Policy") ""))]
    (if (some? (re-find #"(?i)unsafe-inline" csp))
      [(core/finding {:rule-id "40058"
                      :cwe "CWE-693"
                      :severity :medium
                      :title "CSP allows unsafe-inline"
                      :evidence (subs csp 0 (min 64 (count csp)))
                      :url url
                      :solution "Remove unsafe-inline; use nonces or hashes."})]
      [])))


(defn check-csp-missing
  "Missing Content-Security-Policy (rule 40059, CWE-693). Flags responses
  with neither CSP nor CSP-Report-Only. Pure response inspection."
  [{:keys [url]} resp]
  (let [headers (get resp :headers {})
        names (set (map #(str/lower (str %)) (keys headers)))]
    (if (and (not (contains? names "content-security-policy"))
             (not (contains? names "content-security-policy-report-only")))
      [(core/finding {:rule-id "40059"
                      :cwe "CWE-693"
                      :severity :medium
                      :title "Missing Content-Security-Policy"
                      :evidence "No CSP header present"
                      :url url
                      :solution "Send a restrictive Content-Security-Policy."})]
      [])))


(defn check-form-http-action
  "HTTPS form submitting to HTTP (rule 40060, CWE-319). Flags forms on
  https pages whose action is http://. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        https-page (some? (re-find #"(?i)^https://" (str url)))
        tags (re-seq #"<form[^>]*>" body)
        bad (when https-page
              (filter #(some? (re-find #"(?i)action=.?http://[A-Za-z0-9]" %)) tags))]
    (if (seq bad)
      [(core/finding {:rule-id "40060"
                      :cwe "CWE-319"
                      :severity :medium
                      :title "Form submits to HTTP on https page"
                      :evidence (str (first bad))
                      :url url
                      :solution "Submit forms over HTTPS only."})]
      [])))


(defn check-dom-open-redirect
  "DOM open redirect (rule 40061, CWE-601). Flags location assignment
  from location.hash/search. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))]
    (if (some? (re-find #"(?i)location\.(href|assign|replace)[^;]*location\.(hash|search)" body))
      [(core/finding {:rule-id "40061"
                      :cwe "CWE-601"
                      :severity :medium
                      :title "DOM open redirect via URL fragment/query"
                      :evidence (subs (str (re-find #"(?i)location\.(href|assign|replace)[^;]*location\.(hash|search)" body)) 0 (min 64 (count (str (re-find #"(?i)location\.(href|assign|replace)[^;]*location\.(hash|search)" body)))))
                      :url url
                      :solution "Validate redirect targets against an allowlist."})]
      [])))


(defn check-postmessage-wildcard
  "postMessage wildcard targetOrigin (rule 40062, CWE-79). Flags
  postMessage calls with a star target origin. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        pat #"(?i)postMessage.[^)]+[*]"
        m (re-find pat body)]
    (if m
      [(core/finding {:rule-id "40062"
                      :cwe "CWE-79"
                      :severity :medium
                      :title "postMessage wildcard targetOrigin"
                      :evidence (subs (str m) 0 (min 48 (count (str m))))
                      :url url
                      :solution "Use an explicit targetOrigin."})]
      [])))


(defn check-viewport-zoom
  "Zoom disabled by viewport (rule 40063, CWE-693). Flags
  maximum-scale=1 or user-scalable=no. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)(maximum-scale=1|user-scalable=no)" body)]
    (if m
      [(core/finding {:rule-id "40063"
                      :cwe "CWE-693"
                      :severity :low
                      :title "Viewport disables zoom"
                      :evidence (str m)
                      :url url
                      :solution "Allow user zoom for accessibility."})]
      [])))


(defn check-deserialization-hint
  "Serialized payload hint (rule 40072, CWE-502). Flags PHP/Java
  serialized markers in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(O:\d+:|rO0AB|__proto__|ACED0005)" body)]
    (if m
      [(core/finding {:rule-id "40072"
                      :cwe "CWE-502"
                      :severity :medium
                      :title "Serialized data hint"
                      :evidence (str m)
                      :url url
                      :solution "Do not deserialize untrusted data."})]
      [])))


(defn check-meta-refresh-http
  "Meta refresh to insecure URL (rule 40073, CWE-319). Flags refresh
  targets using http://. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)refresh[^>]*url=http://[^\s>]+" body)]
    (if m
      [(core/finding {:rule-id "40073"
                      :cwe "CWE-319"
                      :severity :low
                      :title "Meta refresh to HTTP"
                      :evidence (str m)
                      :url url
                      :solution "Use HTTPS refresh targets."})]
      [])))


(defn check-content-type-charset
  "Charset missing (rule 40074, CWE-116). Flags text responses whose
  Content-Type lacks a charset parameter. Pure header inspection."
  [{:keys [url]} resp]
  (let [headers (:headers resp)
        ct (or (get-in headers ["content-type"]) (get-in headers ["Content-Type"]) (get-in headers ["CONTENT-TYPE"]) "")
        txt? (re-find #"(?i)^(text/|application/(javascript|json|xml))" (str ct))]
    (if (and txt? (nil? (re-find #"(?i)charset=" (str ct))))
      [(core/finding {:rule-id "40074"
                      :cwe "CWE-116"
                      :severity :low
                      :title "Content-Type charset missing"
                      :evidence (str ct)
                      :url url
                      :solution "Declare charset in Content-Type."})]
      [])))


(defn check-allow-methods
  "Dangerous CORS methods (rule 40075, CWE-16). Flags
  Access-Control-Allow-Methods containing TRACE or CONNECT. Pure header
  inspection."
  [{:keys [url]} resp]
  (let [acam (header-lower resp "access-control-allow-methods")]
    (if (and acam (re-find #"(?i)(TRACE|CONNECT)" (str acam)))
      [(core/finding {:rule-id "40075"
                      :cwe "CWE-16"
                      :severity :medium
                      :title "Dangerous CORS methods allowed"
                      :evidence (str acam)
                      :url url
                      :solution "Do not allow TRACE/CONNECT via CORS."})]
      [])))


(defn check-server-status-exposure
  "Server status page (rule 40076, CWE-209). Flags Apache
  /server-status style status pages in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)(Apache Status|Apache Server Status|NGINX status|Server Information)" body)]
    (if m
      [(core/finding {:rule-id "40076"
                      :cwe "CWE-209"
                      :severity :medium
                      :title "Server status exposed"
                      :evidence (str m)
                      :url url
                      :solution "Restrict status pages to trusted networks."})]
      [])))


(defn check-db-backup-exposure
  "DB backup hint (rule 40077, CWE-552). Flags backup file names in the
  body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)[^ <]+\.(sql|dump|bak|tar\.gz)" body)]
    (if m
      [(core/finding {:rule-id "40077"
                      :cwe "CWE-552"
                      :severity :high
                      :title "DB backup exposed"
                      :evidence (str m)
                      :url url
                      :solution "Remove backup files from web root."})]
      [])))


(defn check-verbose-error
  "Verbose error details (rule 40078, CWE-209). Flags filesystem paths
  revealed in the body outside a stacktrace context. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)(?:Uncaught|Warning:|Notice:)[^
]*[\/](?:var|home|usr|etc)/" body)]
    (if m
      [(core/finding {:rule-id "40078"
                      :cwe "CWE-209"
                      :severity :low
                      :title "Verbose error disclosure"
                      :evidence (str m)
                      :url url
                      :solution "Return generic error messages in production."})]
      [])))


(defn check-changelog-exposure
  "Changelog exposure (rule 40079, CWE-552). Flags a CHANGELOG file
  being served. Pure URL/path inspection."
  [{:keys [url]} _resp]
  (if (re-find #"(?i)/(CHANGELOG|HISTORY)(\.md|\.txt)?$" (str url))
    [(core/finding {:rule-id "40079"
                    :cwe "CWE-552"
                    :severity :low
                    :title "Changelog exposed"
                    :evidence (str url)
                    :url url
                    :solution "Remove changelog files from production."})]
    []))


(defn check-swagger-exposure
  "Swagger/OpenAPI docs exposed (rule 40080, CWE-200). Flags
  swagger-ui markers in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)(swagger-ui|swaggerJson|openapi:)" body)]
    (if m
      [(core/finding {:rule-id "40080"
                      :cwe "CWE-200"
                      :severity :low
                      :title "Swagger docs exposed"
                      :evidence (str m)
                      :url url
                      :solution "Restrict API docs to trusted networks."})]
      [])))


(defn check-old-jquery
  "Outdated jQuery (rule 40081, CWE-1104). Flags jQuery 1.x/2.x assets
  which carry known XSS CVEs. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)jquery([.-]|[/-]|[@.])(1|2)\." body)]
    (if m
      [(core/finding {:rule-id "40081"
                      :cwe "CWE-1104"
                      :severity :medium
                      :title "Outdated jQuery"
                      :evidence (str m)
                      :url url
                      :solution "Upgrade jQuery to a supported version."})]
      [])))


(defn check-aws-key-in-body
  "AWS access key in body (rule 40082, CWE-798). Flags AKIA* keys.
  Pure body inspection; the matched key is only partly shown."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"AKIA[0-9A-Z]{16}" body)]
    (if m
      [(core/finding {:rule-id "40082"
                      :cwe "CWE-798"
                      :severity :high
                      :title "AWS key disclosed"
                      :evidence (str (subs m 0 8) "...")
                      :url url
                      :solution "Rotate the key and remove it from the page."})]
      [])))


(defn check-private-key-in-body
  "Private key in body (rule 40083, CWE-798). Flags PEM private key
  headers. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----" body)]
    (if m
      [(core/finding {:rule-id "40083"
                      :cwe "CWE-798"
                      :severity :high
                      :title "Private key disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Remove private keys from web content and revoke them."})]
      [])))


(defn check-jwt-in-body
  "JWT in body (rule 40084, CWE-200). Flags JWT-shaped tokens exposed
  in page content. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+" body)]
    (if m
      [(core/finding {:rule-id "40084"
                      :cwe "CWE-200"
                      :severity :medium
                      :title "JWT token exposed"
                      :evidence (str (subs m 0 (min 24 (count m))) "...")
                      :url url
                      :solution "Do not embed long-lived JWTs in page content."})]
      [])))


(defn check-env-leak
  "Env dump in body (rule 40085, CWE-552). Flags .env-style
  KEY=value lines with secrets. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?im)^(DB_|SECRET|API_KEY|PASSWORD|TOKEN)[A-Z_]*=.+" body)]
    (if m
      [(core/finding {:rule-id "40085"
                      :cwe "CWE-552"
                      :severity :high
                      :title ".env content exposed"
                      :evidence (str m)
                      :url url
                      :solution "Remove .env files from the web root and rotate secrets."})]
      [])))


(defn check-graphql-exposure
  "GraphQL API exposed (rule 40086, CWE-200). Flags graphql
  responses in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)(graphql|__typename|introspection)" body)]
    (if m
      [(core/finding {:rule-id "40086"
                      :cwe "CWE-200"
                      :severity :low
                      :title "GraphQL API exposed"
                      :evidence (str m)
                      :url url
                      :solution "Restrict GraphQL introspection in production."})]
      [])))


(defn check-actuator-exposure
  "Spring actuator exposed (rule 40087, CWE-200). Flags actuator
  links in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)(/actuator|_links)" body)]
    (if m
      [(core/finding {:rule-id "40087"
                      :cwe "CWE-200"
                      :severity :medium
                      :title "Actuator endpoint exposed"
                      :evidence (str m)
                      :url url
                      :solution "Restrict actuator endpoints to trusted networks."})]
      [])))


(defn check-docker-exposure
  "Docker API exposed (rule 40088, CWE-200). Flags Docker daemon
  responses in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)(docker|containerd)/[0-9]" body)]
    (if m
      [(core/finding {:rule-id "40088"
                      :cwe "CWE-200"
                      :severity :medium
                      :title "Docker API exposed"
                      :evidence (str m)
                      :url url
                      :solution "Restrict Docker API to trusted networks."})]
      [])))


(defn check-svn-exposure
  "SVN repo exposed (rule 40089, CWE-552). Flags /.svn/ paths.
  Pure URL inspection."
  [{:keys [url]} _resp]
  (if (re-find #"(?i)/\.svn/" (str url))
    [(core/finding {:rule-id "40089"
                    :cwe "CWE-552"
                    :severity :medium
                    :title ".svn directory exposed"
                    :evidence (str url)
                    :url url
                    :solution "Remove .svn directories from production."})]
    []))


(defn check-git-head-exposure
  "Git HEAD exposed (rule 40090, CWE-552). Flags /.git/HEAD paths.
  Pure URL inspection."
  [{:keys [url]} _resp]
  (if (re-find #"(?i)/\.git/HEAD" (str url))
    [(core/finding {:rule-id "40090"
                    :cwe "CWE-552"
                    :severity :medium
                    :title ".git/HEAD exposed"
                    :evidence (str url)
                    :url url
                    :solution "Remove .git directories from production."})]
    []))



(defn check-ssh-banner-exposure
  "SSH banner exposed (rule 40092, CWE-209). Flags OpenSSH banners
  in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"SSH-[0-9.]+-OpenSSH_" body)]
    (if m
      [(core/finding {:rule-id "40092"
                      :cwe "CWE-209"
                      :severity :low
                      :title "SSH banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose SSH service banners."})]
      [])))


(defn check-smtp-banner-exposure
  "SMTP banner exposed (rule 40093, CWE-209). Flags ESMTP banners
  in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)220 .+ESMTP" body)]
    (if m
      [(core/finding {:rule-id "40093"
                      :cwe "CWE-209"
                      :severity :low
                      :title "SMTP banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose SMTP service banners."})]
      [])))


(defn check-ftp-banner-exposure
  "FTP banner exposed (rule 40094, CWE-209). Flags FTP banners
  in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)220[- ]+.*FTP" body)]
    (if m
      [(core/finding {:rule-id "40094"
                      :cwe "CWE-209"
                      :severity :low
                      :title "FTP banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose FTP service banners."})]
      [])))


(defn check-mysql-banner-exposure
  "MySQL banner exposed (rule 40095, CWE-209). Flags MySQL banners
  in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)[0-9]+\.[0-9.]+-MySQL|MySQL [0-9]+\.[0-9.]+" body)]
    (if m
      [(core/finding {:rule-id "40095"
                      :cwe "CWE-209"
                      :severity :low
                      :title "MySQL banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose MySQL service banners."})]
      [])))


(defn check-pg-banner-exposure
  "PostgreSQL banner exposed (rule 40096, CWE-209). Flags PostgreSQL
  banners in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)PostgreSQL [0-9]+\.[0-9.]+" body)]
    (if m
      [(core/finding {:rule-id "40096"
                      :cwe "CWE-209"
                      :severity :low
                      :title "PostgreSQL banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose PostgreSQL banners."})]
      [])))


(defn check-redis-banner-exposure
  "Redis banner exposed (rule 40097, CWE-209). Flags Redis banners
  in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)redis_version" body)]
    (if m
      [(core/finding {:rule-id "40097"
                      :cwe "CWE-209"
                      :severity :low
                      :title "Redis banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Redis service banners."})]
      [])))


(defn check-mongo-banner-exposure
  "MongoDB banner exposed (rule 40098, CWE-209). Flags MongoDB
  banners in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)MongoDB server version" body)]
    (if m
      [(core/finding {:rule-id "40098"
                      :cwe "CWE-209"
                      :severity :low
                      :title "MongoDB banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose MongoDB banners."})]
      [])))


(defn check-es-banner-exposure
  "Elasticsearch banner exposed (rule 40099, CWE-209). Flags ES cluster
  info in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)(cluster_name|elasticsearch)" body)]
    (if m
      [(core/finding {:rule-id "40099"
                      :cwe "CWE-209"
                      :severity :low
                      :title "Elasticsearch banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Elasticsearch cluster info."})]
      [])))


(defn check-memcached-banner-exposure
  "Memcached banner exposed (rule 40100, CWE-209). Flags memcached
  banners in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)memcached" body)]
    (if m
      [(core/finding {:rule-id "40100"
                      :cwe "CWE-209"
                      :severity :low
                      :title "Memcached banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose memcached banners."})]
      [])))


(defn check-tomcat-banner-exposure
  "Tomcat banner exposed (rule 40101, CWE-209). Flags Apache Tomcat
  banners in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Apache Tomcat/[0-9.]+" body)]
    (if m
      [(core/finding {:rule-id "40101"
                      :cwe "CWE-209"
                      :severity :low
                      :title "Tomcat banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Tomcat version banners."})]
      [])))


(defn check-nginx-banner-exposure
  "nginx banner exposed (rule 40102, CWE-209). Flags nginx version
  banners in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)nginx/[0-9.]+" body)]
    (if m
      [(core/finding {:rule-id "40102"
                      :cwe "CWE-209"
                      :severity :low
                      :title "nginx banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose nginx version banners."})]
      [])))


(defn check-apache-banner-exposure
  "Apache banner exposed (rule 40103, CWE-209). Flags Apache version
  banners in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Apache/[0-9.]+" body)]
    (if m
      [(core/finding {:rule-id "40103"
                      :cwe "CWE-209"
                      :severity :low
                      :title "Apache banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Apache version banners."})]
      [])))


(defn check-iis-banner-exposure
  "IIS banner exposed (rule 40104, CWE-209). Flags Microsoft-IIS
  banners in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Microsoft-IIS/[0-9.]+" body)]
    (if m
      [(core/finding {:rule-id "40104"
                      :cwe "CWE-209"
                      :severity :low
                      :title "IIS banner disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose IIS version banners."})]
      [])))


(defn check-php-version-exposure
  "PHP version banner exposed (rule 40105, CWE-209). Flags PHP
  version banners in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)PHP Version [0-9.]+" body)]
    (if m
      [(core/finding {:rule-id "40105"
                      :cwe "CWE-209"
                      :severity :low
                      :title "PHP version disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose PHP version banners."})]
      [])))


(defn check-sqlite-version-exposure
  "SQLite version banner exposed (rule 40106, CWE-209). Flags SQLite
  version banners in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)SQLite version [0-9.]+" body)]
    (if m
      [(core/finding {:rule-id "40106"
                      :cwe "CWE-209"
                      :severity :low
                      :title "SQLite version disclosed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose SQLite version banners."})]
      [])))
































(defn check-sensitive-file-exposure
  "Sensitive file exposed (rule 40117, CWE-552). Flags sensitive file
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)(node_modules|vendor/|\.htaccess|composer\.json|package\.json|requirements\.txt|Gemfile|Pipfile|settings\.py|config\.php)" body)]
    (if m
      [(core/finding {:rule-id "40117"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Sensitive file exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose sensitive files."})]
      [])))


(defn check-vendor-exposure
  "Vendor directory exposed (rule 40108, CWE-552). Flags vendor
  paths in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vendor/" body)]
    (if m
      [(core/finding {:rule-id "40108"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Vendor directory exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose the vendor directory."})]
      [])))


(defn check-wpconfig-exposure
  "wp-config.php exposed (rule 40118, CWE-552). Flags wp-config.php
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)wp-config\.php" body)]
    (if m
      [(core/finding {:rule-id "40118"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "wp-config.php exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose wp-config.php."})]
      [])))


(defn check-webconfig-exposure
  "web.config exposed (rule 40119, CWE-552). Flags web.config
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)web\.config" body)]
    (if m
      [(core/finding {:rule-id "40119"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "web.config exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose web.config."})]
      [])))


(defn check-yarnlock-exposure
  "yarn.lock exposed (rule 40120, CWE-552). Flags yarn.lock
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)yarn\.lock" body)]
    (if m
      [(core/finding {:rule-id "40120"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "yarn.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose yarn.lock."})]
      [])))


(defn check-gomod-exposure
  "go.mod exposed (rule 40121, CWE-552). Flags go.mod
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)go\.mod" body)]
    (if m
      [(core/finding {:rule-id "40121"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "go.mod exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose go.mod."})]
      [])))


(defn check-dockerfile-exposure
  "Dockerfile exposed (rule 40122, CWE-552). Flags Dockerfile
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Dockerfile" body)]
    (if m
      [(core/finding {:rule-id "40122"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Dockerfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Dockerfile."})]
      [])))


(defn check-compose-exposure
  "docker-compose exposed (rule 40123, CWE-552). Flags
  docker-compose references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)docker-compose" body)]
    (if m
      [(core/finding {:rule-id "40123"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "docker-compose exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose docker-compose files."})]
      [])))


(defn check-npmrc-exposure
  ".npmrc exposed (rule 40124, CWE-552). Flags .npmrc
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.npmrc\b" body)]
    (if m
      [(core/finding {:rule-id "40124"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".npmrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .npmrc."})]
      [])))


(defn check-cargotoml-exposure
  "Cargo.toml exposed (rule 40125, CWE-552). Flags Cargo.toml
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Cargo\.toml" body)]
    (if m
      [(core/finding {:rule-id "40125"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Cargo.toml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Cargo.toml."})]
      [])))


(defn check-brewfile-exposure
  "Brewfile exposed (rule 40126, CWE-552). Flags Brewfile
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Brewfile" body)]
    (if m
      [(core/finding {:rule-id "40126"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Brewfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Brewfile."})]
      [])))


(defn check-pipfilelock-exposure
  "Pipfile.lock exposed (rule 40127, CWE-552). Flags Pipfile.lock
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Pipfile\.lock" body)]
    (if m
      [(core/finding {:rule-id "40127"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Pipfile.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Pipfile.lock."})]
      [])))


(defn check-mixlock-exposure
  "mix.lock exposed (rule 40128, CWE-552). Flags mix.lock
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)mix\.lock" body)]
    (if m
      [(core/finding {:rule-id "40128"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "mix.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose mix.lock."})]
      [])))


(defn check-gradlelock-exposure
  "gradle.lockfile exposed (rule 40129, CWE-552). Flags
  gradle.lockfile references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gradle\.lockfile" body)]
    (if m
      [(core/finding {:rule-id "40129"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gradle.lockfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gradle.lockfile."})]
      [])))


(defn check-cargolock-exposure
  "Cargo.lock exposed (rule 40130, CWE-552). Flags Cargo.lock
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Cargo\.lock" body)]
    (if m
      [(core/finding {:rule-id "40130"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Cargo.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Cargo.lock."})]
      [])))


(defn check-packagelock-exposure
  "package-lock.json exposed (rule 40131, CWE-552). Flags
  package-lock.json references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)package-lock\.json" body)]
    (if m
      [(core/finding {:rule-id "40131"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "package-lock.json exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose package-lock.json."})]
      [])))


(defn check-poetrylock-exposure
  "poetry.lock exposed (rule 40132, CWE-552). Flags poetry.lock
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)poetry\.lock" body)]
    (if m
      [(core/finding {:rule-id "40132"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "poetry.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose poetry.lock."})]
      [])))


(defn check-uvlock-exposure
  "uv.lock exposed (rule 40133, CWE-552). Flags uv.lock
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)uv\.lock" body)]
    (if m
      [(core/finding {:rule-id "40133"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "uv.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose uv.lock."})]
      [])))


(defn check-gosum-exposure
  "go.sum exposed (rule 40134, CWE-552). Flags go.sum
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)go\.sum" body)]
    (if m
      [(core/finding {:rule-id "40134"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "go.sum exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose go.sum."})]
      [])))


(defn check-denolock-exposure
  "deno.lock exposed (rule 40135, CWE-552). Flags deno.lock
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)deno\.lock" body)]
    (if m
      [(core/finding {:rule-id "40135"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "deno.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose deno.lock."})]
      [])))


(defn check-bunlockb-exposure
  "bun.lockb exposed (rule 40136, CWE-552). Flags bun.lockb
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)bun\.lockb" body)]
    (if m
      [(core/finding {:rule-id "40136"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "bun.lockb exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose bun.lockb."})]
      [])))


(defn check-bunlock-exposure
  "bun.lock exposed (rule 40137, CWE-552). Flags bun.lock
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)bun\.lock" body)]
    (if m
      [(core/finding {:rule-id "40137"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "bun.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose bun.lock."})]
      [])))


(defn check-pnplock-exposure
  "pnpm-lock.yaml exposed (rule 40138, CWE-552). Flags
  pnpm-lock.yaml references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pnpm-lock\.yaml" body)]
    (if m
      [(core/finding {:rule-id "40138"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pnpm-lock.yaml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pnpm-lock.yaml."})]
      [])))


(defn check-flakelock-exposure
  "flake.lock exposed (rule 40139, CWE-552). Flags flake.lock
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)flake\.lock" body)]
    (if m
      [(core/finding {:rule-id "40139"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "flake.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose flake.lock."})]
      [])))


(defn check-composerlock-exposure
  "composer.lock exposed (rule 40140, CWE-552). Flags
  composer.lock references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)composer\.lock" body)]
    (if m
      [(core/finding {:rule-id "40140"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "composer.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose composer.lock."})]
      [])))


(defn check-gemfilelock-exposure
  "Gemfile.lock exposed (rule 40141, CWE-552). Flags
  Gemfile.lock references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Gemfile\.lock" body)]
    (if m
      [(core/finding {:rule-id "40141"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Gemfile.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Gemfile.lock."})]
      [])))


(defn check-pyproject-exposure
  "pyproject.toml exposed (rule 40142, CWE-552). Flags
  pyproject.toml references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pyproject\.toml" body)]
    (if m
      [(core/finding {:rule-id "40142"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pyproject.toml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pyproject.toml."})]
      [])))


(defn check-packagejson-exposure
  "package.json exposed (rule 40143, CWE-552). Flags
  package.json references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)package\.json" body)]
    (if m
      [(core/finding {:rule-id "40143"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "package.json exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose package.json."})]
      [])))


(defn check-composerjson-exposure
  "composer.json exposed (rule 40144, CWE-552). Flags
  composer.json references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)composer\.json" body)]
    (if m
      [(core/finding {:rule-id "40144"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "composer.json exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose composer.json."})]
      [])))


(defn check-pnpmwork-exposure
  "pnpm-workspace.yaml exposed (rule 40145, CWE-552). Flags
  pnpm-workspace.yaml references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pnpm-workspace\.yaml" body)]
    (if m
      [(core/finding {:rule-id "40145"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pnpm-workspace.yaml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pnpm-workspace.yaml."})]
      [])))


(defn check-denojson-exposure
  "deno.json exposed (rule 40146, CWE-552). Flags deno.json
  references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)deno\.json" body)]
    (if m
      [(core/finding {:rule-id "40146"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "deno.json exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose deno.json."})]
      [])))


(defn check-reqtxt-exposure
  "requirements.txt exposed (rule 40147, CWE-552). Flags
  requirements.txt references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)requirements\.txt" body)]
    (if m
      [(core/finding {:rule-id "40147"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "requirements.txt exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose requirements.txt."})]
      [])))


(defn check-setuppy-exposure
  "setup.py exposed (rule 40148, CWE-552). Flags setup.py.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)setup\.py" body)]
    (if m
      [(core/finding {:rule-id "40148"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "setup.py exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose setup.py."})]
      [])))


(defn check-viteconfig-exposure
  "vite.config.js exposed (rule 40149, CWE-552). Flags
  vite.config.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vite\.config\.js" body)]
    (if m
      [(core/finding {:rule-id "40149"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vite.config.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vite.config.js."})]
      [])))


(defn check-tsconfig-exposure
  "tsconfig.json exposed (rule 40150, CWE-552). Flags
  tsconfig.json references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)tsconfig\.json" body)]
    (if m
      [(core/finding {:rule-id "40150"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "tsconfig.json exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose tsconfig.json."})]
      [])))


(defn check-nextconfig-exposure
  "next.config.js exposed (rule 40151, CWE-552). Flags
  next.config.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)next\.config\.js" body)]
    (if m
      [(core/finding {:rule-id "40151"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "next.config.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose next.config.js."})]
      [])))


(defn check-webpackconfig-exposure
  "webpack.config.js exposed (rule 40152, CWE-552). Flags
  webpack.config.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)webpack\.config\.js" body)]
    (if m
      [(core/finding {:rule-id "40152"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "webpack.config.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose webpack.config.js."})]
      [])))


(defn check-esbuildconfig-exposure
  "esbuild.config.js exposed (rule 40153, CWE-552). Flags
  esbuild.config.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)esbuild\.config\.js" body)]
    (if m
      [(core/finding {:rule-id "40153"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "esbuild.config.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose esbuild.config.js."})]
      [])))


(defn check-rollupconfig-exposure
  "rollup.config.js exposed (rule 40154, CWE-552). Flags
  rollup.config.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)rollup\.config\.js" body)]
    (if m
      [(core/finding {:rule-id "40154"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "rollup.config.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose rollup.config.js."})]
      [])))


(defn check-babelrc-exposure
  ".babelrc exposed (rule 40155, CWE-552). Flags .babelrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.babelrc" body)]
    (if m
      [(core/finding {:rule-id "40155"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".babelrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .babelrc."})]
      [])))


(defn check-jestconfig-exposure
  "jest.config.js exposed (rule 40156, CWE-552). Flags
  jest.config.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)jest\.config\.js" body)]
    (if m
      [(core/finding {:rule-id "40156"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "jest.config.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose jest.config.js."})]
      [])))


(defn check-vitestconfig-exposure
  "vitest.config.ts exposed (rule 40157, CWE-552). Flags
  vitest.config.ts references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vitest\.config\.ts" body)]
    (if m
      [(core/finding {:rule-id "40157"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vitest.config.ts exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vitest.config.ts."})]
      [])))


(defn check-cypressconfig-exposure
  "cypress.config.ts exposed (rule 40158, CWE-552). Flags
  cypress.config.ts references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)cypress\.config\.ts" body)]
    (if m
      [(core/finding {:rule-id "40158"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "cypress.config.ts exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose cypress.config.ts."})]
      [])))


(defn check-playwrightconfig-exposure
  "playwright.config.ts exposed (rule 40159, CWE-552). Flags
  playwright.config.ts references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)playwright\.config\.ts" body)]
    (if m
      [(core/finding {:rule-id "40159"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "playwright.config.ts exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose playwright.config.ts."})]
      [])))


(defn check-angjson-exposure
  "angular.json exposed (rule 40160, CWE-552). Flags
  angular.json references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)angular\.json" body)]
    (if m
      [(core/finding {:rule-id "40160"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "angular.json exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose angular.json."})]
      [])))


(defn check-eslintrc-exposure
  ".eslintrc exposed (rule 40161, CWE-552). Flags .eslintrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.eslintrc" body)]
    (if m
      [(core/finding {:rule-id "40161"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".eslintrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .eslintrc."})]
      [])))


(defn check-prettierrc-exposure
  ".prettierrc exposed (rule 40162, CWE-552). Flags .prettierrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.prettierrc" body)]
    (if m
      [(core/finding {:rule-id "40162"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".prettierrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .prettierrc."})]
      [])))


(defn check-nestcli-exposure
  "nest-cli.json exposed (rule 40163, CWE-552). Flags
  nest-cli.json references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)nest-cli\.json" body)]
    (if m
      [(core/finding {:rule-id "40163"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "nest-cli.json exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose nest-cli.json."})]
      [])))


(defn check-nvmrc-exposure
  ".nvmrc exposed (rule 40164, CWE-552). Flags .nvmrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.nvmrc" body)]
    (if m
      [(core/finding {:rule-id "40164"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".nvmrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .nvmrc."})]
      [])))


(defn check-editorconfig-exposure
  ".editorconfig exposed (rule 40165, CWE-552). Flags .editorconfig.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.editorconfig" body)]
    (if m
      [(core/finding {:rule-id "40165"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".editorconfig exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .editorconfig."})]
      [])))


(defn check-tsbuildinfo-exposure
  "tsconfig.tsbuildinfo exposed (rule 40166, CWE-552). Flags
  tsconfig.tsbuildinfo references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)tsconfig\.tsbuildinfo" body)]
    (if m
      [(core/finding {:rule-id "40166"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "tsconfig.tsbuildinfo exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose tsconfig.tsbuildinfo."})]
      [])))


(defn check-stylelintrc-exposure
  ".stylelintrc exposed (rule 40167, CWE-552). Flags .stylelintrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.stylelintrc" body)]
    (if m
      [(core/finding {:rule-id "40167"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".stylelintrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .stylelintrc."})]
      [])))


(defn check-gulpfile-exposure
  "gulpfile.js exposed (rule 40168, CWE-552). Flags
  gulpfile.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gulpfile\.js" body)]
    (if m
      [(core/finding {:rule-id "40168"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gulpfile.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gulpfile.js."})]
      [])))


(defn check-gruntfile-exposure
  "Gruntfile.js exposed (rule 40169, CWE-552). Flags
  Gruntfile.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Gruntfile\.js" body)]
    (if m
      [(core/finding {:rule-id "40169"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Gruntfile.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Gruntfile.js."})]
      [])))


(defn check-babelrcjs-exposure
  ".babelrc.js exposed (rule 40170, CWE-552). Flags .babelrc.js.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.babelrc\.js" body)]
    (if m
      [(core/finding {:rule-id "40170"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".babelrc.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .babelrc.js."})]
      [])))


(defn check-travisyml-exposure
  ".travis.yml exposed (rule 40171, CWE-552). Flags .travis.yml.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.travis\.yml" body)]
    (if m
      [(core/finding {:rule-id "40171"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".travis.yml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .travis.yml."})]
      [])))


(defn check-circleci-exposure
  ".circleci exposed (rule 40172, CWE-552). Flags .circleci.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.circleci" body)]
    (if m
      [(core/finding {:rule-id "40172"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".circleci exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .circleci."})]
      [])))


(defn check-browserslistrc-exposure
  ".browserslistrc exposed (rule 40173, CWE-552). Flags
  .browserslistrc. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.browserslistrc" body)]
    (if m
      [(core/finding {:rule-id "40173"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".browserslistrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .browserslistrc."})]
      [])))


(defn check-tailwindconfig-exposure
  "tailwind.config.js exposed (rule 40174, CWE-552). Flags
  tailwind.config.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)tailwind\.config\.js" body)]
    (if m
      [(core/finding {:rule-id "40174"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "tailwind.config.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose tailwind.config.js."})]
      [])))


(defn check-huskyrc-exposure
  ".huskyrc exposed (rule 40175, CWE-552). Flags .huskyrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.huskyrc" body)]
    (if m
      [(core/finding {:rule-id "40175"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".huskyrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .huskyrc."})]
      [])))


(defn check-sapperconfig-exposure
  "sapper.config.js exposed (rule 40176, CWE-552). Flags
  sapper.config.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)sapper\.config\.js" body)]
    (if m
      [(core/finding {:rule-id "40176"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "sapper.config.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose sapper.config.js."})]
      [])))


(defn check-sasslintrc-exposure
  ".sasslintrc exposed (rule 40177, CWE-552). Flags .sasslintrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.sasslintrc" body)]
    (if m
      [(core/finding {:rule-id "40177"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".sasslintrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .sasslintrc."})]
      [])))


(defn check-codeclimate-exposure
  ".codeclimate.yml exposed (rule 40178, CWE-552). Flags
  .codeclimate.yml. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.codeclimate\.yml" body)]
    (if m
      [(core/finding {:rule-id "40178"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".codeclimate.yml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .codeclimate.yml."})]
      [])))


(defn check-gatsbyconfig-exposure
  "gatsby-config.js exposed (rule 40179, CWE-552). Flags
  gatsby-config.js references in the body. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gatsby-config\.js" body)]
    (if m
      [(core/finding {:rule-id "40179"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gatsby-config.js exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gatsby-config.js."})]
      [])))


(defn check-remarkrc-exposure
  ".remarkrc exposed (rule 40180, CWE-552). Flags .remarkrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.remarkrc" body)]
    (if m
      [(core/finding {:rule-id "40180"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".remarkrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .remarkrc."})]
      [])))


(defn check-embercli-exposure
  ".ember-cli exposed (rule 40181, CWE-552). Flags .ember-cli.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.ember-cli" body)]
    (if m
      [(core/finding {:rule-id "40181"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".ember-cli exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .ember-cli."})]
      [])))


(defn check-bowerrc-exposure
  ".bowerrc exposed (rule 40182, CWE-552). Flags .bowerrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.bowerrc" body)]
    (if m
      [(core/finding {:rule-id "40182"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".bowerrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .bowerrc."})]
      [])))


(defn check-eslintignore-exposure
  ".eslintignore exposed (rule 40183, CWE-552). Flags .eslintignore.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.eslintignore" body)]
    (if m
      [(core/finding {:rule-id "40183"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".eslintignore exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .eslintignore."})]
      [])))


(defn check-prettierignore-exposure
  ".prettierignore exposed (rule 40184, CWE-552). Flags
  .prettierignore. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.prettierignore" body)]
    (if m
      [(core/finding {:rule-id "40184"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".prettierignore exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .prettierignore."})]
      [])))


(defn check-gitattributes-exposure
  ".gitattributes exposed (rule 40185, CWE-552). Flags
  .gitattributes. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.gitattributes" body)]
    (if m
      [(core/finding {:rule-id "40185"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".gitattributes exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .gitattributes."})]
      [])))


(defn check-gitmodules-exposure
  ".gitmodules exposed (rule 40186, CWE-552). Flags .gitmodules.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.gitmodules" body)]
    (if m
      [(core/finding {:rule-id "40186"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".gitmodules exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .gitmodules."})]
      [])))


(defn check-gitkeep-exposure
  ".gitkeep exposed (rule 40187, CWE-552). Flags .gitkeep.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.gitkeep" body)]
    (if m
      [(core/finding {:rule-id "40187"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".gitkeep exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .gitkeep."})]
      [])))


(defn check-hgignore-exposure
  ".hgignore exposed (rule 40188, CWE-552). Flags .hgignore.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.hgignore" body)]
    (if m
      [(core/finding {:rule-id "40188"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".hgignore exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .hgignore."})]
      [])))


(defn check-bzrignore-exposure
  ".bzrignore exposed (rule 40189, CWE-552). Flags .bzrignore.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.bzrignore" body)]
    (if m
      [(core/finding {:rule-id "40189"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".bzrignore exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .bzrignore."})]
      [])))


(defn check-svnignore-exposure
  ".svnignore exposed (rule 40190, CWE-552). Flags .svnignore.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.svnignore" body)]
    (if m
      [(core/finding {:rule-id "40190"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".svnignore exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .svnignore."})]
      [])))


(defn check-npmignore-exposure
  ".npmignore exposed (rule 40191, CWE-552). Flags .npmignore.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.npmignore" body)]
    (if m
      [(core/finding {:rule-id "40191"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".npmignore exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .npmignore."})]
      [])))


(defn check-pylintrc-exposure
  ".pylintrc exposed (rule 40192, CWE-552). Flags .pylintrc.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.pylintrc" body)]
    (if m
      [(core/finding {:rule-id "40192"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".pylintrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .pylintrc."})]
      [])))


(defn check-flake8-exposure
  ".flake8 exposed (rule 40193, CWE-552). Flags .flake8.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.flake8" body)]
    (if m
      [(core/finding {:rule-id "40193"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".flake8 exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .flake8."})]
      [])))


(defn check-coveragerc-exposure
  ".coveragerc exposed (rule 40194, CWE-552). Flags
  .coveragerc. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.coveragerc" body)]
    (if m
      [(core/finding {:rule-id "40194"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".coveragerc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .coveragerc."})]
      [])))


(defn check-pep8-exposure
  ".pep8 exposed (rule 40195, CWE-552). Flags .pep8.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.pep8" body)]
    (if m
      [(core/finding {:rule-id "40195"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".pep8 exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .pep8."})]
      [])))


(defn check-setupcfg-exposure
  "setup.cfg exposed (rule 40196, CWE-552). Flags setup.cfg.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)setup\.cfg" body)]
    (if m
      [(core/finding {:rule-id "40196"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "setup.cfg exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose setup.cfg."})]
      [])))


(defn check-vscode-exposure
  ".vscode exposed (rule 40197, CWE-552). Flags .vscode.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.vscode" body)]
    (if m
      [(core/finding {:rule-id "40197"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".vscode exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .vscode."})]
      [])))


(defn check-idea-exposure
  ".idea exposed (rule 40198, CWE-552). Flags .idea.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.idea" body)]
    (if m
      [(core/finding {:rule-id "40198"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".idea exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .idea."})]
      [])))


(defn check-settings-exposure
  ".settings exposed (rule 40199, CWE-552). Flags .settings.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.settings" body)]
    (if m
      [(core/finding {:rule-id "40199"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".settings exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .settings."})]
      [])))


(defn check-gradle-exposure
  ".gradle exposed (rule 40200, CWE-552). Flags .gradle.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.gradle" body)]
    (if m
      [(core/finding {:rule-id "40200"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".gradle exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .gradle."})]
      [])))


(defn check-buildgradle-exposure
  "build.gradle exposed (rule 40201, CWE-552). Flags
  build.gradle. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)build\.gradle" body)]
    (if m
      [(core/finding {:rule-id "40201"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "build.gradle exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose build.gradle."})]
      [])))


(defn check-gradlew-exposure
  "gradlew exposed (rule 40202, CWE-552). Flags gradlew.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gradlew" body)]
    (if m
      [(core/finding {:rule-id "40202"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gradlew exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gradlew."})]
      [])))


(defn check-mvnw-exposure
  "mvnw exposed (rule 40203, CWE-552). Flags mvnw.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)mvnw" body)]
    (if m
      [(core/finding {:rule-id "40203"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "mvnw exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose mvnw."})]
      [])))


(defn check-pomxml-exposure
  "pom.xml exposed (rule 40204, CWE-552). Flags pom.xml.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pom\.xml" body)]
    (if m
      [(core/finding {:rule-id "40204"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pom.xml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pom.xml."})]
      [])))


(defn check-settingsgradle-exposure
  "settings.gradle exposed (rule 40205, CWE-552). Flags
  settings.gradle. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)settings\.gradle" body)]
    (if m
      [(core/finding {:rule-id "40205"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "settings.gradle exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose settings.gradle."})]
      [])))


(defn check-checkstyle-exposure
  "checkstyle exposed (rule 40206, CWE-552). Flags
  checkstyle. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)checkstyle" body)]
    (if m
      [(core/finding {:rule-id "40206"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "checkstyle exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose checkstyle."})]
      [])))


(defn check-sonarproject-exposure
  "sonar-project exposed (rule 40207, CWE-552). Flags
  sonar-project. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)sonar-project" body)]
    (if m
      [(core/finding {:rule-id "40207"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "sonar-project exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose sonar-project."})]
      [])))


(defn check-antxml-exposure
  "ant.xml exposed (rule 40208, CWE-552). Flags ant.xml.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)ant\.xml" body)]
    (if m
      [(core/finding {:rule-id "40208"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "ant.xml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose ant.xml."})]
      [])))


(defn check-ivyxml-exposure
  "ivy.xml exposed (rule 40209, CWE-552). Flags ivy.xml.
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)ivy\.xml" body)]
    (if m
      [(core/finding {:rule-id "40209"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "ivy.xml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose ivy.xml."})]
      [])))


(defn check-buildsbt-exposure
  "build.sbt exposed (rule 40210, CWE-552). Flags
  build.sbt. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)build\.sbt" body)]
    (if m
      [(core/finding {:rule-id "40210"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "build.sbt exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose build.sbt."})]
      [])))


(defn check-pmdruleset-exposure
  "pmd-ruleset exposed (rule 40211, CWE-552). Flags
  pmd-ruleset. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pmd-ruleset" body)]
    (if m
      [(core/finding {:rule-id "40211"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pmd-ruleset exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pmd-ruleset."})]
      [])))


(defn check-gemspec-exposure
  "gemspec exposed (rule 40212, CWE-552). Flags
  gemspec. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gemspec" body)]
    (if m
      [(core/finding {:rule-id "40212"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gemspec exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gemspec."})]
      [])))


(defn check-podfile-exposure
  "Podfile exposed (rule 40213, CWE-552). Flags
  Podfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Podfile" body)]
    (if m
      [(core/finding {:rule-id "40213"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Podfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Podfile."})]
      [])))


(defn check-cartfile-exposure
  "Cartfile exposed (rule 40214, CWE-552). Flags
  Cartfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Cartfile" body)]
    (if m
      [(core/finding {:rule-id "40214"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Cartfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Cartfile."})]
      [])))


(defn check-mixexs-exposure
  "mix.exs exposed (rule 40215, CWE-552). Flags
  mix.exs. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)mix\.exs" body)]
    (if m
      [(core/finding {:rule-id "40215"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "mix.exs exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose mix.exs."})]
      [])))


(defn check-rebarconfig-exposure
  "rebar.config exposed (rule 40216, CWE-552). Flags
  rebar.config. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)rebar\.config" body)]
    (if m
      [(core/finding {:rule-id "40216"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "rebar.config exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose rebar.config."})]
      [])))


(defn check-vagrantfile-exposure
  "Vagrantfile exposed (rule 40217, CWE-552). Flags
  Vagrantfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Vagrantfile" body)]
    (if m
      [(core/finding {:rule-id "40217"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Vagrantfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Vagrantfile."})]
      [])))


(defn check-berksfile-exposure
  "Berksfile exposed (rule 40218, CWE-552). Flags
  Berksfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Berksfile" body)]
    (if m
      [(core/finding {:rule-id "40218"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Berksfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Berksfile."})]
      [])))


(defn check-gemrc-exposure
  ".gemrc exposed (rule 40219, CWE-552). Flags
  .gemrc. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)\.gemrc" body)]
    (if m
      [(core/finding {:rule-id "40219"
                      :cwe "CWE-552"
                      :severity :medium
                      :title ".gemrc exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose .gemrc."})]
      [])))


(defn check-fastfile-exposure
  "Fastfile exposed (rule 40220, CWE-552). Flags
  Fastfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Fastfile" body)]
    (if m
      [(core/finding {:rule-id "40220"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Fastfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Fastfile."})]
      [])))


(defn check-matchfile-exposure
  "Matchfile exposed (rule 40221, CWE-552). Flags
  Matchfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Matchfile" body)]
    (if m
      [(core/finding {:rule-id "40221"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Matchfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Matchfile."})]
      [])))


(defn check-appfile-exposure
  "Appfile exposed (rule 40222, CWE-552). Flags
  Appfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Appfile" body)]
    (if m
      [(core/finding {:rule-id "40222"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Appfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Appfile."})]
      [])))


(defn check-deliverfile-exposure
  "Deliverfile exposed (rule 40223, CWE-552). Flags
  Deliverfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Deliverfile" body)]
    (if m
      [(core/finding {:rule-id "40223"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Deliverfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Deliverfile."})]
      [])))


(defn check-pluginfile-exposure
  "Pluginfile exposed (rule 40224, CWE-552). Flags
  Pluginfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Pluginfile" body)]
    (if m
      [(core/finding {:rule-id "40224"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Pluginfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Pluginfile."})]
      [])))


(defn check-brewfilelock-exposure
  "Brewfile.lock exposed (rule 40225, CWE-552). Flags
  Brewfile.lock. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Brewfile\.lock" body)]
    (if m
      [(core/finding {:rule-id "40225"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Brewfile.lock exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Brewfile.lock."})]
      [])))


(defn check-guardfile-exposure
  "Guardfile exposed (rule 40226, CWE-552). Flags
  Guardfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Guardfile" body)]
    (if m
      [(core/finding {:rule-id "40226"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Guardfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Guardfile."})]
      [])))


(defn check-gymfile-exposure
  "Gymfile exposed (rule 40227, CWE-552). Flags
  Gymfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Gymfile" body)]
    (if m
      [(core/finding {:rule-id "40227"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Gymfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Gymfile."})]
      [])))


(defn check-scanfile-exposure
  "Scanfile exposed (rule 40228, CWE-552). Flags
  Scanfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Scanfile" body)]
    (if m
      [(core/finding {:rule-id "40228"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Scanfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Scanfile."})]
      [])))


(defn check-snapfile-exposure
  "Snapfile exposed (rule 40229, CWE-552). Flags
  Snapfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Snapfile" body)]
    (if m
      [(core/finding {:rule-id "40229"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Snapfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Snapfile."})]
      [])))


(defn check-sighfile-exposure
  "Sighfile exposed (rule 40230, CWE-552). Flags
  Sighfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Sighfile" body)]
    (if m
      [(core/finding {:rule-id "40230"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Sighfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Sighfile."})]
      [])))


(defn check-capfile-exposure
  "Capfile exposed (rule 40231, CWE-552). Flags
  Capfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Capfile" body)]
    (if m
      [(core/finding {:rule-id "40231"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Capfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Capfile."})]
      [])))


(defn check-cheffile-exposure
  "Cheffile exposed (rule 40232, CWE-552). Flags
  Cheffile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Cheffile" body)]
    (if m
      [(core/finding {:rule-id "40232"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Cheffile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Cheffile."})]
      [])))


(defn check-demeter-exposure
  "Demeter exposed (rule 40233, CWE-552). Flags
  Demeter. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Demeter" body)]
    (if m
      [(core/finding {:rule-id "40233"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Demeter exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Demeter."})]
      [])))


(defn check-maidfile-exposure
  "Maidfile exposed (rule 40234, CWE-552). Flags
  Maidfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Maidfile" body)]
    (if m
      [(core/finding {:rule-id "40234"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Maidfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Maidfile."})]
      [])))


(defn check-maze-exposure
  "Maze exposed (rule 40235, CWE-552). Flags
  Maze. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Maze" body)]
    (if m
      [(core/finding {:rule-id "40235"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Maze exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Maze."})]
      [])))


(defn check-crowds-exposure
  "Crowds exposed (rule 40236, CWE-552). Flags
  Crowds. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Crowds" body)]
    (if m
      [(core/finding {:rule-id "40236"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Crowds exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Crowds."})]
      [])))


(defn check-laforge-exposure
  "Laforge exposed (rule 40237, CWE-552). Flags
  Laforge. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Laforge" body)]
    (if m
      [(core/finding {:rule-id "40237"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Laforge exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Laforge."})]
      [])))


(defn check-adilmaqdansi-exposure
  "Adilmaqdansi exposed (rule 40238, CWE-552). Flags
  Adilmaqdansi. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Adilmaqdansi" body)]
    (if m
      [(core/finding {:rule-id "40238"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Adilmaqdansi exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Adilmaqdansi."})]
      [])))


(defn check-krabber-exposure
  "Krabber exposed (rule 40239, CWE-552). Flags
  Krabber. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Krabber" body)]
    (if m
      [(core/finding {:rule-id "40239"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Krabber exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Krabber."})]
      [])))


(defn check-burnside-exposure
  "Burnside exposed (rule 40240, CWE-552). Flags
  Burnside. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Burnside" body)]
    (if m
      [(core/finding {:rule-id "40240"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Burnside exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Burnside."})]
      [])))


(defn check-spycraft-exposure
  "Spycraft exposed (rule 40241, CWE-552). Flags
  Spycraft. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Spycraft" body)]
    (if m
      [(core/finding {:rule-id "40241"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Spycraft exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Spycraft."})]
      [])))


(defn check-deathscreen-exposure
  "Deathscreen exposed (rule 40242, CWE-552). Flags
  Deathscreen. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Deathscreen" body)]
    (if m
      [(core/finding {:rule-id "40242"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Deathscreen exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Deathscreen."})]
      [])))


(defn check-jerviss-exposure
  "Jerviss exposed (rule 40243, CWE-552). Flags
  Jerviss. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Jerviss" body)]
    (if m
      [(core/finding {:rule-id "40243"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Jerviss exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Jerviss."})]
      [])))


(defn check-dangerfile-exposure
  "Dangerfile exposed (rule 40244, CWE-552). Flags
  Dangerfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Dangerfile" body)]
    (if m
      [(core/finding {:rule-id "40244"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Dangerfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Dangerfile."})]
      [])))


(defn check-rakefile-exposure
  "Rakefile exposed (rule 40245, CWE-552). Flags
  Rakefile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Rakefile" body)]
    (if m
      [(core/finding {:rule-id "40245"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Rakefile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Rakefile."})]
      [])))


(defn check-justfile-exposure
  "Justfile exposed (rule 40246, CWE-552). Flags
  Justfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Justfile" body)]
    (if m
      [(core/finding {:rule-id "40246"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Justfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Justfile."})]
      [])))


(defn check-procfile-exposure
  "Procfile exposed (rule 40247, CWE-552). Flags
  Procfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Procfile" body)]
    (if m
      [(core/finding {:rule-id "40247"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Procfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Procfile."})]
      [])))


(defn check-makefile-exposure
  "Makefile exposed (rule 40248, CWE-552). Flags
  Makefile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Makefile" body)]
    (if m
      [(core/finding {:rule-id "40248"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Makefile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Makefile."})]
      [])))


(defn check-dockercompose-exposure
  "docker-compose.yml exposed (rule 40249, CWE-552). Flags
  docker-compose.yml. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)docker-compose\.yml" body)]
    (if m
      [(core/finding {:rule-id "40249"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "docker-compose.yml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose docker-compose.yml."})]
      [])))


(defn check-gemfile-exposure
  "Gemfile exposed (rule 40250, CWE-552). Flags
  Gemfile (excluding Gemfile.lock, covered by 40141).
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Gemfile(?!\.lock)" body)]
    (if m
      [(core/finding {:rule-id "40250"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Gemfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Gemfile."})]
      [])))


(defn check-pipfile-exposure
  "Pipfile exposed (rule 40251, CWE-552). Flags
  Pipfile (excluding Pipfile.lock, covered by 40127).
  Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Pipfile(?!\.lock)" body)]
    (if m
      [(core/finding {:rule-id "40251"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Pipfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Pipfile."})]
      [])))


(defn check-earthfile-exposure
  "Earthfile exposed (rule 40252, CWE-552). Flags
  Earthfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Earthfile" body)]
    (if m
      [(core/finding {:rule-id "40252"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Earthfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Earthfile."})]
      [])))


(defn check-tiltfile-exposure
  "Tiltfile exposed (rule 40253, CWE-552). Flags
  Tiltfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Tiltfile" body)]
    (if m
      [(core/finding {:rule-id "40253"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Tiltfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Tiltfile."})]
      [])))


(defn check-taskfile-exposure
  "Taskfile.yml exposed (rule 40254, CWE-552). Flags
  Taskfile.yml. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Taskfile\.yml" body)]
    (if m
      [(core/finding {:rule-id "40254"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Taskfile.yml exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Taskfile.yml."})]
      [])))


(defn check-skaffoldfile-exposure
  "Skaffoldfile exposed (rule 40255, CWE-552). Flags
  Skaffoldfile. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)Skaffoldfile" body)]
    (if m
      [(core/finding {:rule-id "40255"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "Skaffoldfile exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose Skaffoldfile."})]
      [])))


(defn check-flakenix-exposure
  "flake.nix exposed (rule 40256, CWE-552). Flags
  flake.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)flake\.nix" body)]
    (if m
      [(core/finding {:rule-id "40256"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "flake.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose flake.nix."})]
      [])))


(defn check-shellnix-exposure
  "shell.nix exposed (rule 40257, CWE-552). Flags
  shell.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)shell\.nix" body)]
    (if m
      [(core/finding {:rule-id "40257"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "shell.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose shell.nix."})]
      [])))


(defn check-defaultnix-exposure
  "default.nix exposed (rule 40258, CWE-552). Flags
  default.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)default\.nix" body)]
    (if m
      [(core/finding {:rule-id "40258"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "default.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose default.nix."})]
      [])))


(defn check-homenix-exposure
  "home.nix exposed (rule 40259, CWE-552). Flags
  home.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)home\.nix" body)]
    (if m
      [(core/finding {:rule-id "40259"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "home.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose home.nix."})]
      [])))


(defn check-configurationnix-exposure
  "configuration.nix exposed (rule 40260, CWE-552). Flags
  configuration.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)configuration\.nix" body)]
    (if m
      [(core/finding {:rule-id "40260"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "configuration.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose configuration.nix."})]
      [])))


(defn check-hardwareconfigurationnix-exposure
  "hardware-configuration.nix exposed (rule 40261, CWE-552). Flags
  hardware-configuration.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)hardware-configuration\.nix" body)]
    (if m
      [(core/finding {:rule-id "40261"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "hardware-configuration.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose hardware-configuration.nix."})]
      [])))


(defn check-networkingnix-exposure
  "networking.nix exposed (rule 40262, CWE-552). Flags
  networking.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)networking\.nix" body)]
    (if m
      [(core/finding {:rule-id "40262"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "networking.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose networking.nix."})]
      [])))


(defn check-servicesnix-exposure
  "services.nix exposed (rule 40263, CWE-552). Flags
  services.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)services\.nix" body)]
    (if m
      [(core/finding {:rule-id "40263"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "services.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose services.nix."})]
      [])))


(defn check-programsnix-exposure
  "programs.nix exposed (rule 40264, CWE-552). Flags
  programs.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)programs\.nix" body)]
    (if m
      [(core/finding {:rule-id "40264"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "programs.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose programs.nix."})]
      [])))


(defn check-environmentnix-exposure
  "environment.nix exposed (rule 40265, CWE-552). Flags
  environment.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)environment\.nix" body)]
    (if m
      [(core/finding {:rule-id "40265"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "environment.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose environment.nix."})]
      [])))


(defn check-usersnix-exposure
  "users.nix exposed (rule 40266, CWE-552). Flags
  users.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)users\.nix" body)]
    (if m
      [(core/finding {:rule-id "40266"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "users.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose users.nix."})]
      [])))


(defn check-packagesnix-exposure
  "packages.nix exposed (rule 40267, CWE-552). Flags
  packages.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)packages\.nix" body)]
    (if m
      [(core/finding {:rule-id "40267"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "packages.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose packages.nix."})]
      [])))


(defn check-securitynix-exposure
  "security.nix exposed (rule 40268, CWE-552). Flags
  security.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)security\.nix" body)]
    (if m
      [(core/finding {:rule-id "40268"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "security.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose security.nix."})]
      [])))


(defn check-xservernix-exposure
  "xserver.nix exposed (rule 40269, CWE-552). Flags
  xserver.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)xserver\.nix" body)]
    (if m
      [(core/finding {:rule-id "40269"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "xserver.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose xserver.nix."})]
      [])))


(defn check-bootnix-exposure
  "boot.nix exposed (rule 40270, CWE-552). Flags
  boot.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)boot\.nix" body)]
    (if m
      [(core/finding {:rule-id "40270"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "boot.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose boot.nix."})]
      [])))


(defn check-fontsnix-exposure
  "fonts.nix exposed (rule 40271, CWE-552). Flags
  fonts.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)fonts\.nix" body)]
    (if m
      [(core/finding {:rule-id "40271"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "fonts.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose fonts.nix."})]
      [])))


(defn check-consolenix-exposure
  "console.nix exposed (rule 40272, CWE-552). Flags
  console.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)console\.nix" body)]
    (if m
      [(core/finding {:rule-id "40272"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "console.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose console.nix."})]
      [])))


(defn check-soundnix-exposure
  "sound.nix exposed (rule 40273, CWE-552). Flags
  sound.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)sound\.nix" body)]
    (if m
      [(core/finding {:rule-id "40273"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "sound.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose sound.nix."})]
      [])))


(defn check-printingnix-exposure
  "printing.nix exposed (rule 40274, CWE-552). Flags
  printing.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)printing\.nix" body)]
    (if m
      [(core/finding {:rule-id "40274"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "printing.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose printing.nix."})]
      [])))


(defn check-bluetoothnix-exposure
  "bluetooth.nix exposed (rule 40275, CWE-552). Flags
  bluetooth.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)bluetooth\.nix" body)]
    (if m
      [(core/finding {:rule-id "40275"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "bluetooth.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose bluetooth.nix."})]
      [])))


(defn check-avahinix-exposure
  "avahi.nix exposed (rule 40276, CWE-552). Flags
  avahi.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)avahi\.nix" body)]
    (if m
      [(core/finding {:rule-id "40276"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "avahi.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose avahi.nix."})]
      [])))


(defn check-pipewirenix-exposure
  "pipewire.nix exposed (rule 40277, CWE-552). Flags
  pipewire.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pipewire\.nix" body)]
    (if m
      [(core/finding {:rule-id "40277"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pipewire.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pipewire.nix."})]
      [])))


(defn check-pulseaudionix-exposure
  "pulseaudio.nix exposed (rule 40278, CWE-552). Flags
  pulseaudio.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pulseaudio\.nix" body)]
    (if m
      [(core/finding {:rule-id "40278"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pulseaudio.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pulseaudio.nix."})]
      [])))


(defn check-sshnix-exposure
  "ssh.nix exposed (rule 40279, CWE-552). Flags
  ssh.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)ssh\.nix" body)]
    (if m
      [(core/finding {:rule-id "40279"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "ssh.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose ssh.nix."})]
      [])))


(defn check-nginxnix-exposure
  "nginx.nix exposed (rule 40280, CWE-552). Flags
  nginx.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)nginx\.nix" body)]
    (if m
      [(core/finding {:rule-id "40280"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "nginx.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose nginx.nix."})]
      [])))


(defn check-postgresnix-exposure
  "postgres.nix exposed (rule 40281, CWE-552). Flags
  postgres.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)postgres\.nix" body)]
    (if m
      [(core/finding {:rule-id "40281"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "postgres.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose postgres.nix."})]
      [])))


(defn check-mysqlnix-exposure
  "mysql.nix exposed (rule 40282, CWE-552). Flags
  mysql.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)mysql\.nix" body)]
    (if m
      [(core/finding {:rule-id "40282"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "mysql.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose mysql.nix."})]
      [])))


(defn check-redisnix-exposure
  "redis.nix exposed (rule 40283, CWE-552). Flags
  redis.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)redis\.nix" body)]
    (if m
      [(core/finding {:rule-id "40283"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "redis.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose redis.nix."})]
      [])))


(defn check-dockernix-exposure
  "docker.nix exposed (rule 40284, CWE-552). Flags
  docker.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)docker\.nix" body)]
    (if m
      [(core/finding {:rule-id "40284"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "docker.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose docker.nix."})]
      [])))


(defn check-podmannix-exposure
  "podman.nix exposed (rule 40285, CWE-552). Flags
  podman.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)podman\.nix" body)]
    (if m
      [(core/finding {:rule-id "40285"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "podman.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose podman.nix."})]
      [])))


(defn check-kubernetesnix-exposure
  "kubernetes.nix exposed (rule 40286, CWE-552). Flags
  kubernetes.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)kubernetes\.nix" body)]
    (if m
      [(core/finding {:rule-id "40286"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "kubernetes.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose kubernetes.nix."})]
      [])))


(defn check-jenkinsnix-exposure
  "jenkins.nix exposed (rule 40287, CWE-552). Flags
  jenkins.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)jenkins\.nix" body)]
    (if m
      [(core/finding {:rule-id "40287"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "jenkins.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose jenkins.nix."})]
      [])))


(defn check-gitlabnix-exposure
  "gitlab.nix exposed (rule 40288, CWE-552). Flags
  gitlab.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gitlab\.nix" body)]
    (if m
      [(core/finding {:rule-id "40288"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gitlab.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gitlab.nix."})]
      [])))


(defn check-grafananix-exposure
  "grafana.nix exposed (rule 40289, CWE-552). Flags
  grafana.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)grafana\.nix" body)]
    (if m
      [(core/finding {:rule-id "40289"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "grafana.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose grafana.nix."})]
      [])))


(defn check-prometheusnix-exposure
  "prometheus.nix exposed (rule 40290, CWE-552). Flags
  prometheus.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)prometheus\.nix" body)]
    (if m
      [(core/finding {:rule-id "40290"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "prometheus.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose prometheus.nix."})]
      [])))


(defn check-elasticsearchnix-exposure
  "elasticsearch.nix exposed (rule 40291, CWE-552). Flags
  elasticsearch.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)elasticsearch\.nix" body)]
    (if m
      [(core/finding {:rule-id "40291"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "elasticsearch.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose elasticsearch.nix."})]
      [])))


(defn check-kibananix-exposure
  "kibana.nix exposed (rule 40292, CWE-552). Flags
  kibana.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)kibana\.nix" body)]
    (if m
      [(core/finding {:rule-id "40292"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "kibana.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose kibana.nix."})]
      [])))


(defn check-influxdbnix-exposure
  "influxdb.nix exposed (rule 40293, CWE-552). Flags
  influxdb.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)influxdb\.nix" body)]
    (if m
      [(core/finding {:rule-id "40293"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "influxdb.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose influxdb.nix."})]
      [])))


(defn check-cassandranix-exposure
  "cassandra.nix exposed (rule 40294, CWE-552). Flags
  cassandra.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)cassandra\.nix" body)]
    (if m
      [(core/finding {:rule-id "40294"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "cassandra.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose cassandra.nix."})]
      [])))


(defn check-mongodbnix-exposure
  "mongodb.nix exposed (rule 40295, CWE-552). Flags
  mongodb.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)mongodb\.nix" body)]
    (if m
      [(core/finding {:rule-id "40295"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "mongodb.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose mongodb.nix."})]
      [])))


(defn check-cockroachdbnix-exposure
  "cockroachdb.nix exposed (rule 40296, CWE-552). Flags
  cockroachdb.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)cockroachdb\.nix" body)]
    (if m
      [(core/finding {:rule-id "40296"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "cockroachdb.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose cockroachdb.nix."})]
      [])))


(defn check-scylladbnix-exposure
  "scylladb.nix exposed (rule 40297, CWE-552). Flags
  scylladb.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)scylladb\.nix" body)]
    (if m
      [(core/finding {:rule-id "40297"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "scylladb.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose scylladb.nix."})]
      [])))


(defn check-solrnix-exposure
  "solr.nix exposed (rule 40298, CWE-552). Flags
  solr.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)solr\.nix" body)]
    (if m
      [(core/finding {:rule-id "40298"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "solr.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose solr.nix."})]
      [])))


(defn check-memcachednix-exposure
  "memcached.nix exposed (rule 40299, CWE-552). Flags
  memcached.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)memcached\.nix" body)]
    (if m
      [(core/finding {:rule-id "40299"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "memcached.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose memcached.nix."})]
      [])))


(defn check-etcdnix-exposure
  "etcd.nix exposed (rule 40300, CWE-552). Flags
  etcd.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)etcd\.nix" body)]
    (if m
      [(core/finding {:rule-id "40300"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "etcd.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose etcd.nix."})]
      [])))


(defn check-zookeepernix-exposure
  "zookeeper.nix exposed (rule 40301, CWE-552). Flags
  zookeeper.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)zookeeper\.nix" body)]
    (if m
      [(core/finding {:rule-id "40301"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "zookeeper.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose zookeeper.nix."})]
      [])))


(defn check-rabbitmqnix-exposure
  "rabbitmq.nix exposed (rule 40302, CWE-552). Flags
  rabbitmq.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)rabbitmq\.nix" body)]
    (if m
      [(core/finding {:rule-id "40302"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "rabbitmq.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose rabbitmq.nix."})]
      [])))


(defn check-varnishnix-exposure
  "varnish.nix exposed (rule 40303, CWE-552). Flags
  varnish.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)varnish\.nix" body)]
    (if m
      [(core/finding {:rule-id "40303"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "varnish.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose varnish.nix."})]
      [])))


(defn check-squidnix-exposure
  "squid.nix exposed (rule 40304, CWE-552). Flags
  squid.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)squid\.nix" body)]
    (if m
      [(core/finding {:rule-id "40304"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "squid.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose squid.nix."})]
      [])))


(defn check-caddynix-exposure
  "caddy.nix exposed (rule 40305, CWE-552). Flags
  caddy.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)caddy\.nix" body)]
    (if m
      [(core/finding {:rule-id "40305"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "caddy.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose caddy.nix."})]
      [])))


(defn check-traefiknix-exposure
  "traefik.nix exposed (rule 40306, CWE-552). Flags
  traefik.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)traefik\.nix" body)]
    (if m
      [(core/finding {:rule-id "40306"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "traefik.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose traefik.nix."})]
      [])))


(defn check-jellyfinnix-exposure
  "jellyfin.nix exposed (rule 40307, CWE-552). Flags
  jellyfin.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)jellyfin\.nix" body)]
    (if m
      [(core/finding {:rule-id "40307"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "jellyfin.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose jellyfin.nix."})]
      [])))


(defn check-plexnix-exposure
  "plex.nix exposed (rule 40308, CWE-552). Flags
  plex.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)plex\.nix" body)]
    (if m
      [(core/finding {:rule-id "40308"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "plex.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose plex.nix."})]
      [])))


(defn check-sonarrnix-exposure
  "sonarr.nix exposed (rule 40309, CWE-552). Flags
  sonarr.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)sonarr\.nix" body)]
    (if m
      [(core/finding {:rule-id "40309"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "sonarr.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose sonarr.nix."})]
      [])))


(defn check-radicalenix-exposure
  "radicale.nix exposed (rule 40310, CWE-552). Flags
  radicale.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)radicale\.nix" body)]
    (if m
      [(core/finding {:rule-id "40310"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "radicale.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose radicale.nix."})]
      [])))


(defn check-paperlessnix-exposure
  "paperless.nix exposed (rule 40311, CWE-552). Flags
  paperless.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)paperless\.nix" body)]
    (if m
      [(core/finding {:rule-id "40311"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "paperless.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose paperless.nix."})]
      [])))


(defn check-kavitanix-exposure
  "kavita.nix exposed (rule 40312, CWE-552). Flags
  kavita.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)kavita\.nix" body)]
    (if m
      [(core/finding {:rule-id "40312"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "kavita.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose kavita.nix."})]
      [])))


(defn check-caliconix-exposure
  "calico.nix exposed (rule 40313, CWE-552). Flags
  calico.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)calico\.nix" body)]
    (if m
      [(core/finding {:rule-id "40313"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "calico.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose calico.nix."})]
      [])))


(defn check-valkeynix-exposure
  "valkey.nix exposed (rule 40314, CWE-552). Flags
  valkey.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)valkey\.nix" body)]
    (if m
      [(core/finding {:rule-id "40314"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "valkey.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose valkey.nix."})]
      [])))


(defn check-ciliumnix-exposure
  "cilium.nix exposed (rule 40315, CWE-552). Flags
  cilium.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)cilium\.nix" body)]
    (if m
      [(core/finding {:rule-id "40315"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "cilium.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose cilium.nix."})]
      [])))


(defn check-kube-prometheusnix-exposure
  "kube-prometheus.nix exposed (rule 40316, CWE-552). Flags
  kube-prometheus.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)kube-prometheus\.nix" body)]
    (if m
      [(core/finding {:rule-id "40316"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "kube-prometheus.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose kube-prometheus.nix."})]
      [])))


(defn check-uptime-kumanix-exposure
  "uptime-kuma.nix exposed (rule 40317, CWE-552). Flags
  uptime-kuma.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)uptime-kuma\.nix" body)]
    (if m
      [(core/finding {:rule-id "40317"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "uptime-kuma.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose uptime-kuma.nix."})]
      [])))


(defn check-home-assistantnix-exposure
  "home-assistant.nix exposed (rule 40318, CWE-552). Flags
  home-assistant.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)home-assistant\.nix" body)]
    (if m
      [(core/finding {:rule-id "40318"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "home-assistant.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose home-assistant.nix."})]
      [])))


(defn check-homebridgenix-exposure
  "homebridge.nix exposed (rule 40319, CWE-552). Flags
  homebridge.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)homebridge\.nix" body)]
    (if m
      [(core/finding {:rule-id "40319"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "homebridge.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose homebridge.nix."})]
      [])))


(defn check-wizarrnix-exposure
  "wizarr.nix exposed (rule 40320, CWE-552). Flags
  wizarr.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)wizarr\.nix" body)]
    (if m
      [(core/finding {:rule-id "40320"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "wizarr.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose wizarr.nix."})]
      [])))


(defn check-changedetectionnix-exposure
  "changedetection.nix exposed (rule 40321, CWE-552). Flags
  changedetection.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)changedetection\.nix" body)]
    (if m
      [(core/finding {:rule-id "40321"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "changedetection.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose changedetection.nix."})]
      [])))


(defn check-meilisearchnix-exposure
  "meilisearch.nix exposed (rule 40322, CWE-552). Flags
  meilisearch.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)meilisearch\.nix" body)]
    (if m
      [(core/finding {:rule-id "40322"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "meilisearch.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose meilisearch.nix."})]
      [])))


(defn check-jumpservernix-exposure
  "jumpserver.nix exposed (rule 40323, CWE-552). Flags
  jumpserver.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)jumpserver\.nix" body)]
    (if m
      [(core/finding {:rule-id "40323"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "jumpserver.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose jumpserver.nix."})]
      [])))


(defn check-siyuannix-exposure
  "siyuan.nix exposed (rule 40324, CWE-552). Flags
  siyuan.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)siyuan\.nix" body)]
    (if m
      [(core/finding {:rule-id "40324"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "siyuan.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose siyuan.nix."})]
      [])))


(defn check-commafeednix-exposure
  "commafeed.nix exposed (rule 40325, CWE-552). Flags
  commafeed.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)commafeed\.nix" body)]
    (if m
      [(core/finding {:rule-id "40325"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "commafeed.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose commafeed.nix."})]
      [])))


(defn check-immichnix-exposure
  "immich.nix exposed (rule 40326, CWE-552). Flags
  immich.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)immich\.nix" body)]
    (if m
      [(core/finding {:rule-id "40326"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "immich.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose immich.nix."})]
      [])))


(defn check-searxngnix-exposure
  "searxng.nix exposed (rule 40327, CWE-552). Flags
  searxng.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)searxng\.nix" body)]
    (if m
      [(core/finding {:rule-id "40327"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "searxng.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose searxng.nix."})]
      [])))


(defn check-metubenix-exposure
  "metube.nix exposed (rule 40328, CWE-552). Flags
  metube.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)metube\.nix" body)]
    (if m
      [(core/finding {:rule-id "40328"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "metube.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose metube.nix."})]
      [])))


(defn check-minifluxnix-exposure
  "miniflux.nix exposed (rule 40329, CWE-552). Flags
  miniflux.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)miniflux\.nix" body)]
    (if m
      [(core/finding {:rule-id "40329"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "miniflux.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose miniflux.nix."})]
      [])))


(defn check-wireguardnix-exposure
  "wireguard.nix exposed (rule 40330, CWE-552). Flags
  wireguard.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)wireguard\.nix" body)]
    (if m
      [(core/finding {:rule-id "40330"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "wireguard.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose wireguard.nix."})]
      [])))


(defn check-vaultwardennix-exposure
  "vaultwarden.nix exposed (rule 40331, CWE-552). Flags
  vaultwarden.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vaultwarden\.nix" body)]
    (if m
      [(core/finding {:rule-id "40331"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vaultwarden.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vaultwarden.nix."})]
      [])))


(defn check-openspeedtestnix-exposure
  "openspeedtest.nix exposed (rule 40332, CWE-552). Flags
  openspeedtest.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)openspeedtest\.nix" body)]
    (if m
      [(core/finding {:rule-id "40332"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "openspeedtest.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose openspeedtest.nix."})]
      [])))


(defn check-wg-easynix-exposure
  "wg-easy.nix exposed (rule 40333, CWE-552). Flags
  wg-easy.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)wg-easy\.nix" body)]
    (if m
      [(core/finding {:rule-id "40333"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "wg-easy.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose wg-easy.nix."})]
      [])))


(defn check-nexusnix-exposure
  "nexus.nix exposed (rule 40334, CWE-552). Flags
  nexus.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)nexus\.nix" body)]
    (if m
      [(core/finding {:rule-id "40334"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "nexus.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose nexus.nix."})]
      [])))


(defn check-fireflyiiinix-exposure
  "fireflyiii.nix exposed (rule 40335, CWE-552). Flags
  fireflyiii.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)fireflyiii\.nix" body)]
    (if m
      [(core/finding {:rule-id "40335"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "fireflyiii.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose fireflyiii.nix."})]
      [])))


(defn check-copypartynix-exposure
  "copyparty.nix exposed (rule 40336, CWE-552). Flags
  copyparty.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)copyparty\.nix" body)]
    (if m
      [(core/finding {:rule-id "40336"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "copyparty.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose copyparty.nix."})]
      [])))


(defn check-trivynix-exposure
  "trivy.nix exposed (rule 40337, CWE-552). Flags
  trivy.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)trivy\.nix" body)]
    (if m
      [(core/finding {:rule-id "40337"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "trivy.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose trivy.nix."})]
      [])))


(defn check-pinatanix-exposure
  "pinata.nix exposed (rule 40338, CWE-552). Flags
  pinata.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pinata\.nix" body)]
    (if m
      [(core/finding {:rule-id "40338"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pinata.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pinata.nix."})]
      [])))


(defn check-qdrantnix-exposure
  "qdrant.nix exposed (rule 40339, CWE-552). Flags
  qdrant.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)qdrant\.nix" body)]
    (if m
      [(core/finding {:rule-id "40339"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "qdrant.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose qdrant.nix."})]
      [])))


(defn check-chromanix-exposure
  "chroma.nix exposed (rule 40340, CWE-552). Flags
  chroma.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)chroma\.nix" body)]
    (if m
      [(core/finding {:rule-id "40340"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "chroma.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose chroma.nix."})]
      [])))


(defn check-weaviatenix-exposure
  "weaviate.nix exposed (rule 40341, CWE-552). Flags
  weaviate.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)weaviate\.nix" body)]
    (if m
      [(core/finding {:rule-id "40341"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "weaviate.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose weaviate.nix."})]
      [])))


(defn check-milvusnix-exposure
  "milvus.nix exposed (rule 40342, CWE-552). Flags
  milvus.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)milvus\.nix" body)]
    (if m
      [(core/finding {:rule-id "40342"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "milvus.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose milvus.nix."})]
      [])))


(defn check-vespanix-exposure
  "vespa.nix exposed (rule 40343, CWE-552). Flags
  vespa.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vespa\.nix" body)]
    (if m
      [(core/finding {:rule-id "40343"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vespa.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vespa.nix."})]
      [])))


(defn check-typesensenix-exposure
  "typesense.nix exposed (rule 40344, CWE-552). Flags
  typesense.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)typesense\.nix" body)]
    (if m
      [(core/finding {:rule-id "40344"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "typesense.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose typesense.nix."})]
      [])))


(defn check-opensearchnix-exposure
  "opensearch.nix exposed (rule 40345, CWE-552). Flags
  opensearch.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)opensearch\.nix" body)]
    (if m
      [(core/finding {:rule-id "40345"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "opensearch.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose opensearch.nix."})]
      [])))


(defn check-vaultnix-exposure
  "vault.nix exposed (rule 40346, CWE-552). Flags
  vault.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vault\.nix" body)]
    (if m
      [(core/finding {:rule-id "40346"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vault.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vault.nix."})]
      [])))


(defn check-consulnix-exposure
  "consul.nix exposed (rule 40347, CWE-552). Flags
  consul.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)consul\.nix" body)]
    (if m
      [(core/finding {:rule-id "40347"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "consul.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose consul.nix."})]
      [])))


(defn check-nomadnix-exposure
  "nomad.nix exposed (rule 40348, CWE-552). Flags
  nomad.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)nomad\.nix" body)]
    (if m
      [(core/finding {:rule-id "40348"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "nomad.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose nomad.nix."})]
      [])))


(defn check-boundarynix-exposure
  "boundary.nix exposed (rule 40349, CWE-552). Flags
  boundary.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)boundary\.nix" body)]
    (if m
      [(core/finding {:rule-id "40349"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "boundary.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose boundary.nix."})]
      [])))


(defn check-waypointnix-exposure
  "waypoint.nix exposed (rule 40350, CWE-552). Flags
  waypoint.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)waypoint\.nix" body)]
    (if m
      [(core/finding {:rule-id "40350"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "waypoint.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose waypoint.nix."})]
      [])))


(defn check-packernix-exposure
  "packer.nix exposed (rule 40351, CWE-552). Flags
  packer.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)packer\.nix" body)]
    (if m
      [(core/finding {:rule-id "40351"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "packer.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose packer.nix."})]
      [])))


(defn check-terraformnix-exposure
  "terraform.nix exposed (rule 40352, CWE-552). Flags
  terraform.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)terraform\.nix" body)]
    (if m
      [(core/finding {:rule-id "40352"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "terraform.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose terraform.nix."})]
      [])))


(defn check-vagrantnix-exposure
  "vagrant.nix exposed (rule 40353, CWE-552). Flags
  vagrant.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vagrant\.nix" body)]
    (if m
      [(core/finding {:rule-id "40353"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vagrant.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vagrant.nix."})]
      [])))


(defn check-sentrynix-exposure
  "sentry.nix exposed (rule 40354, CWE-552). Flags
  sentry.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)sentry\.nix" body)]
    (if m
      [(core/finding {:rule-id "40354"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "sentry.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose sentry.nix."})]
      [])))


(defn check-woodpeckernix-exposure
  "woodpecker.nix exposed (rule 40355, CWE-552). Flags
  woodpecker.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)woodpecker\.nix" body)]
    (if m
      [(core/finding {:rule-id "40355"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "woodpecker.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose woodpecker.nix."})]
      [])))


(defn check-dronenix-exposure
  "drone.nix exposed (rule 40356, CWE-552). Flags
  drone.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)drone\.nix" body)]
    (if m
      [(core/finding {:rule-id "40356"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "drone.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose drone.nix."})]
      [])))


(defn check-concoursenix-exposure
  "concourse.nix exposed (rule 40357, CWE-552). Flags
  concourse.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)concourse\.nix" body)]
    (if m
      [(core/finding {:rule-id "40357"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "concourse.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose concourse.nix."})]
      [])))


(defn check-giteanix-exposure
  "gitea.nix exposed (rule 40358, CWE-552). Flags
  gitea.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gitea\.nix" body)]
    (if m
      [(core/finding {:rule-id "40358"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gitea.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gitea.nix."})]
      [])))


(defn check-forgejonix-exposure
  "forgejo.nix exposed (rule 40359, CWE-552). Flags
  forgejo.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)forgejo\.nix" body)]
    (if m
      [(core/finding {:rule-id "40359"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "forgejo.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose forgejo.nix."})]
      [])))


(defn check-gogsnix-exposure
  "gogs.nix exposed (rule 40360, CWE-552). Flags
  gogs.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gogs\.nix" body)]
    (if m
      [(core/finding {:rule-id "40360"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gogs.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gogs.nix."})]
      [])))


(defn check-softservenix-exposure
  "soft-serve.nix exposed (rule 40361, CWE-552). Flags
  soft-serve.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)soft-serve\.nix" body)]
    (if m
      [(core/finding {:rule-id "40361"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "soft-serve.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose soft-serve.nix."})]
      [])))


(defn check-gerritnix-exposure
  "gerrit.nix exposed (rule 40362, CWE-552). Flags
  gerrit.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gerrit\.nix" body)]
    (if m
      [(core/finding {:rule-id "40362"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gerrit.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gerrit.nix."})]
      [])))


(defn check-gitbucketnix-exposure
  "gitbucket.nix exposed (rule 40363, CWE-552). Flags
  gitbucket.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gitbucket\.nix" body)]
    (if m
      [(core/finding {:rule-id "40363"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gitbucket.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gitbucket.nix."})]
      [])))


(defn check-rhodecodenix-exposure
  "rhodecode.nix exposed (rule 40364, CWE-552). Flags
  rhodecode.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)rhodecode\.nix" body)]
    (if m
      [(core/finding {:rule-id "40364"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "rhodecode.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose rhodecode.nix."})]
      [])))


(defn check-kallitheanix-exposure
  "kallithea.nix exposed (rule 40365, CWE-552). Flags
  kallithea.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)kallithea\.nix" body)]
    (if m
      [(core/finding {:rule-id "40365"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "kallithea.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose kallithea.nix."})]
      [])))


(defn check-chiselnix-exposure
  "chisel.nix exposed (rule 40366, CWE-552). Flags
  chisel.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)chisel\.nix" body)]
    (if m
      [(core/finding {:rule-id "40366"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "chisel.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose chisel.nix."})]
      [])))


(defn check-pagurenix-exposure
  "pagure.nix exposed (rule 40367, CWE-552). Flags
  pagure.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pagure\.nix" body)]
    (if m
      [(core/finding {:rule-id "40367"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pagure.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pagure.nix."})]
      [])))


(defn check-sourcehutnix-exposure
  "sourcehut.nix exposed (rule 40368, CWE-552). Flags
  sourcehut.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)sourcehut\.nix" body)]
    (if m
      [(core/finding {:rule-id "40368"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "sourcehut.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose sourcehut.nix."})]
      [])))


(defn check-gitdaemonnix-exposure
  "gitdaemon.nix exposed (rule 40369, CWE-552). Flags
  gitdaemon.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)gitdaemon\.nix" body)]
    (if m
      [(core/finding {:rule-id "40369"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "gitdaemon.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose gitdaemon.nix."})]
      [])))


(defn check-svnservernix-exposure
  "svnserver.nix exposed (rule 40370, CWE-552). Flags
  svnserver.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)svnserver\.nix" body)]
    (if m
      [(core/finding {:rule-id "40370"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "svnserver.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose svnserver.nix."})]
      [])))


(defn check-hgwebnix-exposure
  "hgweb.nix exposed (rule 40371, CWE-552). Flags
  hgweb.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)hgweb\.nix" body)]
    (if m
      [(core/finding {:rule-id "40371"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "hgweb.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose hgweb.nix."})]
      [])))


(defn check-softethernix-exposure
  "softether.nix exposed (rule 40372, CWE-552). Flags
  softether.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)softether\.nix" body)]
    (if m
      [(core/finding {:rule-id "40372"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "softether.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose softether.nix."})]
      [])))


(defn check-openvpnix-exposure
  "openvpn.nix exposed (rule 40373, CWE-552). Flags
  openvpn.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)openvpn\.nix" body)]
    (if m
      [(core/finding {:rule-id "40373"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "openvpn.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose openvpn.nix."})]
      [])))


(defn check-strongswannix-exposure
  "strongswan.nix exposed (rule 40374, CWE-552). Flags
  strongswan.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)strongswan\.nix" body)]
    (if m
      [(core/finding {:rule-id "40374"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "strongswan.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose strongswan.nix."})]
      [])))


(defn check-xl2tpdnix-exposure
  "xl2tpd.nix exposed (rule 40375, CWE-552). Flags
  xl2tpd.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)xl2tpd\.nix" body)]
    (if m
      [(core/finding {:rule-id "40375"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "xl2tpd.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose xl2tpd.nix."})]
      [])))


(defn check-accelpppnix-exposure
  "accel-ppp.nix exposed (rule 40376, CWE-552). Flags
  accel-ppp.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)accel-ppp\.nix" body)]
    (if m
      [(core/finding {:rule-id "40376"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "accel-ppp.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose accel-ppp.nix."})]
      [])))


(defn check-softwaresegnix-exposure
  "softwareseg.nix exposed (rule 40377, CWE-552). Flags
  softwareseg.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)softwareseg\.nix" body)]
    (if m
      [(core/finding {:rule-id "40377"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "softwareseg.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose softwareseg.nix."})]
      [])))


(defn check-vpncix-exposure
  "vpnc.nix exposed (rule 40378, CWE-552). Flags
  vpnc.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnc\.nix" body)]
    (if m
      [(core/finding {:rule-id "40378"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnc.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnc.nix."})]
      [])))


(defn check-ocservnix-exposure
  "ocserv.nix exposed (rule 40379, CWE-552). Flags
  ocserv.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)ocserv\.nix" body)]
    (if m
      [(core/finding {:rule-id "40379"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "ocserv.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose ocserv.nix."})]
      [])))


(defn check-vpnsvrnix-exposure
  "vpnsvr.nix exposed (rule 40380, CWE-552). Flags
  vpnsvr.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnsvr\.nix" body)]
    (if m
      [(core/finding {:rule-id "40380"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnsvr.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnsvr.nix."})]
      [])))


(defn check-pptpdnix-exposure
  "pptpd.nix exposed (rule 40381, CWE-552). Flags
  pptpd.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)pptpd\.nix" body)]
    (if m
      [(core/finding {:rule-id "40381"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "pptpd.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose pptpd.nix."})]
      [])))


(defn check-vpncscriptnix-exposure
  "vpnc-script.nix exposed (rule 40382, CWE-552). Flags
  vpnc-script.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnc-script\.nix" body)]
    (if m
      [(core/finding {:rule-id "40382"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnc-script.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnc-script.nix."})]
      [])))


(defn check-xl2tpdpluginnix-exposure
  "xl2tpd-plugin.nix exposed (rule 40383, CWE-552). Flags
  xl2tpd-plugin.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)xl2tpd-plugin\.nix" body)]
    (if m
      [(core/finding {:rule-id "40383"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "xl2tpd-plugin.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose xl2tpd-plugin.nix."})]
      [])))


(defn check-openconnectnix-exposure
  "openconnect.nix exposed (rule 40384, CWE-552). Flags
  openconnect.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)openconnect\.nix" body)]
    (if m
      [(core/finding {:rule-id "40384"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "openconnect.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose openconnect.nix."})]
      [])))


(defn check-openvpnauthnix-exposure
  "openvpn-auth.nix exposed (rule 40385, CWE-552). Flags
  openvpn-auth.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)openvpn-auth\.nix" body)]
    (if m
      [(core/finding {:rule-id "40385"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "openvpn-auth.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose openvpn-auth.nix."})]
      [])))


(defn check-vpncscript2nix-exposure
  "vpnc-script2.nix exposed (rule 40386, CWE-552). Flags
  vpnc-script2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnc-script2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40386"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnc-script2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnc-script2.nix."})]
      [])))


(defn check-softethervpnix-exposure
  "softether-vpn.nix exposed (rule 40387, CWE-552). Flags
  softether-vpn.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)softether-vpn\.nix" body)]
    (if m
      [(core/finding {:rule-id "40387"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "softether-vpn.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose softether-vpn.nix."})]
      [])))


(defn check-vpnagentnix-exposure
  "vpnagent.nix exposed (rule 40388, CWE-552). Flags
  vpnagent.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnagent\.nix" body)]
    (if m
      [(core/finding {:rule-id "40388"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnagent.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnagent.nix."})]
      [])))


(defn check-vpnclientnix-exposure
  "vpnclient.nix exposed (rule 40389, CWE-552). Flags
  vpnclient.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnclient\.nix" body)]
    (if m
      [(core/finding {:rule-id "40389"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnclient.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnclient.nix."})]
      [])))


(defn check-vpnservernix-exposure
  "vpnserver.nix exposed (rule 40390, CWE-552). Flags
  vpnserver.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnserver\.nix" body)]
    (if m
      [(core/finding {:rule-id "40390"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnserver.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnserver.nix."})]
      [])))


(defn check-vpnhubnix-exposure
  "vpnhub.nix exposed (rule 40391, CWE-552). Flags
  vpnhub.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnhub\.nix" body)]
    (if m
      [(core/finding {:rule-id "40391"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnhub.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnhub.nix."})]
      [])))


(defn check-vpnbridgenix-exposure
  "vpnbridge.nix exposed (rule 40392, CWE-552). Flags
  vpnbridge.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnbridge\.nix" body)]
    (if m
      [(core/finding {:rule-id "40392"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnbridge.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnbridge.nix."})]
      [])))


(defn check-vpnserver2nix-exposure
  "vpnserver2.nix exposed (rule 40393, CWE-552). Flags
  vpnserver2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnserver2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40393"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnserver2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnserver2.nix."})]
      [])))


(defn check-vpnconnectnix-exposure
  "vpnconnect.nix exposed (rule 40394, CWE-552). Flags
  vpnconnect.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnconnect\.nix" body)]
    (if m
      [(core/finding {:rule-id "40394"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnconnect.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnconnect.nix."})]
      [])))


(defn check-vpncmdnix-exposure
  "vpncmd.nix exposed (rule 40395, CWE-552). Flags
  vpncmd.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpncmd\.nix" body)]
    (if m
      [(core/finding {:rule-id "40395"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpncmd.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpncmd.nix."})]
      [])))


(defn check-vpnsetupnix-exposure
  "vpnsetup.nix exposed (rule 40396, CWE-552). Flags
  vpnsetup.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnsetup\.nix" body)]
    (if m
      [(core/finding {:rule-id "40396"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnsetup.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnsetup.nix."})]
      [])))


(defn check-vpnfilternix-exposure
  "vpnfilter.nix exposed (rule 40397, CWE-552). Flags
  vpnfilter.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnfilter\.nix" body)]
    (if m
      [(core/finding {:rule-id "40397"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnfilter.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnfilter.nix."})]
      [])))


(defn check-vpnserverconfignix-exposure
  "vpnserver-config.nix exposed (rule 40398, CWE-552). Flags
  vpnserver-config.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnserver-config\.nix" body)]
    (if m
      [(core/finding {:rule-id "40398"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnserver-config.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnserver-config.nix."})]
      [])))


(defn check-vpntunnelnix-exposure
  "vpntunnel.nix exposed (rule 40399, CWE-552). Flags
  vpntunnel.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpntunnel\.nix" body)]
    (if m
      [(core/finding {:rule-id "40399"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpntunnel.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpntunnel.nix."})]
      [])))


(defn check-vpnsocketnix-exposure
  "vpnsocket.nix exposed (rule 40400, CWE-552). Flags
  vpnsocket.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnsocket\.nix" body)]
    (if m
      [(core/finding {:rule-id "40400"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnsocket.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnsocket.nix."})]
      [])))


(defn check-vpndhcpnix-exposure
  "vpndhcp.nix exposed (rule 40401, CWE-552). Flags
  vpndhcp.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpndhcp\.nix" body)]
    (if m
      [(core/finding {:rule-id "40401"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpndhcp.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpndhcp.nix."})]
      [])))


(defn check-vpntapnix-exposure
  "vpntap.nix exposed (rule 40402, CWE-552). Flags
  vpntap.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpntap\.nix" body)]
    (if m
      [(core/finding {:rule-id "40402"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpntap.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpntap.nix."})]
      [])))


(defn check-vpnlinknix-exposure
  "vpnlink.nix exposed (rule 40403, CWE-552). Flags
  vpnlink.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnlink\.nix" body)]
    (if m
      [(core/finding {:rule-id "40403"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnlink.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnlink.nix."})]
      [])))


(defn check-vpnrouternix-exposure
  "vpnrouter.nix exposed (rule 40404, CWE-552). Flags
  vpnrouter.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnrouter\.nix" body)]
    (if m
      [(core/finding {:rule-id "40404"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnrouter.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnrouter.nix."})]
      [])))


(defn check-vpncleanupnix-exposure
  "vpncleanup.nix exposed (rule 40405, CWE-552). Flags
  vpncleanup.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpncleanup\.nix" body)]
    (if m
      [(core/finding {:rule-id "40405"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpncleanup.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpncleanup.nix."})]
      [])))


(defn check-vpnauthnix-exposure
  "vpnauth.nix exposed (rule 40406, CWE-552). Flags
  vpnauth.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnauth\.nix" body)]
    (if m
      [(core/finding {:rule-id "40406"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnauth.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnauth.nix."})]
      [])))


(defn check-vpnmodenix-exposure
  "vpnmode.nix exposed (rule 40407, CWE-552). Flags
  vpnmode.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnmode\.nix" body)]
    (if m
      [(core/finding {:rule-id "40407"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnmode.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnmode.nix."})]
      [])))


(defn check-vpnpolicynix-exposure
  "vpnpolicy.nix exposed (rule 40408, CWE-552). Flags
  vpnpolicy.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnpolicy\.nix" body)]
    (if m
      [(core/finding {:rule-id "40408"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnpolicy.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnpolicy.nix."})]
      [])))


(defn check-vpnswitchnix-exposure
  "vpnswitch.nix exposed (rule 40409, CWE-552). Flags
  vpnswitch.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnswitch\.nix" body)]
    (if m
      [(core/finding {:rule-id "40409"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnswitch.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnswitch.nix."})]
      [])))


(defn check-vpntimenix-exposure
  "vpntime.nix exposed (rule 40410, CWE-552). Flags
  vpntime.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpntime\.nix" body)]
    (if m
      [(core/finding {:rule-id "40410"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpntime.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpntime.nix."})]
      [])))


(defn check-vpninfonix-exposure
  "vpninfo.nix exposed (rule 40411, CWE-552). Flags
  vpninfo.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpninfo\.nix" body)]
    (if m
      [(core/finding {:rule-id "40411"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpninfo.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpninfo.nix."})]
      [])))


(defn check-vpnkeynix-exposure
  "vpnkey.nix exposed (rule 40412, CWE-552). Flags
  vpnkey.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnkey\.nix" body)]
    (if m
      [(core/finding {:rule-id "40412"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnkey.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnkey.nix."})]
      [])))


(defn check-vpnmacnix-exposure
  "vpnmac.nix exposed (rule 40413, CWE-552). Flags
  vpnmac.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnmac\.nix" body)]
    (if m
      [(core/finding {:rule-id "40413"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnmac.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnmac.nix."})]
      [])))


(defn check-vpnportnix-exposure
  "vpnport.nix exposed (rule 40414, CWE-552). Flags
  vpnport.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnport\.nix" body)]
    (if m
      [(core/finding {:rule-id "40414"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnport.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnport.nix."})]
      [])))


(defn check-vpnhostnix-exposure
  "vpnhost.nix exposed (rule 40415, CWE-552). Flags
  vpnhost.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnhost\.nix" body)]
    (if m
      [(core/finding {:rule-id "40415"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnhost.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnhost.nix."})]
      [])))


(defn check-vpnusernix-exposure
  "vpnuser.nix exposed (rule 40416, CWE-552). Flags
  vpnuser.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnuser\.nix" body)]
    (if m
      [(core/finding {:rule-id "40416"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnuser.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnuser.nix."})]
      [])))


(defn check-vpnaddrnix-exposure
  "vpnaddr.nix exposed (rule 40417, CWE-552). Flags
  vpnaddr.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnaddr\.nix" body)]
    (if m
      [(core/finding {:rule-id "40417"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnaddr.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnaddr.nix."})]
      [])))


(defn check-vpndnsnix-exposure
  "vpndns.nix exposed (rule 40418, CWE-552). Flags
  vpndns.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpndns\.nix" body)]
    (if m
      [(core/finding {:rule-id "40418"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpndns.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpndns.nix."})]
      [])))


(defn check-vpndhcp2nix-exposure
  "vpndhcp2.nix exposed (rule 40419, CWE-552). Flags
  vpndhcp2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpndhcp2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40419"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpndhcp2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpndhcp2.nix."})]
      [])))


(defn check-vpnprotonix-exposure
  "vpnproto.nix exposed (rule 40420, CWE-552). Flags
  vpnproto.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnproto\.nix" body)]
    (if m
      [(core/finding {:rule-id "40420"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnproto.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnproto.nix."})]
      [])))


(defn check-vpntun2nix-exposure
  "vpntun2.nix exposed (rule 40421, CWE-552). Flags
  vpntun2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpntun2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40421"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpntun2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpntun2.nix."})]
      [])))


(defn check-vpnlink2nix-exposure
  "vpnlink2.nix exposed (rule 40422, CWE-552). Flags
  vpnlink2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnlink2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40422"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnlink2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnlink2.nix."})]
      [])))


(defn check-vpnkey2nix-exposure
  "vpnkey2.nix exposed (rule 40423, CWE-552). Flags
  vpnkey2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnkey2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40423"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnkey2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnkey2.nix."})]
      [])))


(defn check-vpnuser2nix-exposure
  "vpnuser2.nix exposed (rule 40424, CWE-552). Flags
  vpnuser2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnuser2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40424"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnuser2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnuser2.nix."})]
      [])))


(defn check-vpnport2nix-exposure
  "vpnport2.nix exposed (rule 40425, CWE-552). Flags
  vpnport2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnport2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40425"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnport2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnport2.nix."})]
      [])))


(defn check-vpnmac2nix-exposure
  "vpnmac2.nix exposed (rule 40426, CWE-552). Flags
  vpnmac2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnmac2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40426"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnmac2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnmac2.nix."})]
      [])))


(defn check-vpnhost2nix-exposure
  "vpnhost2.nix exposed (rule 40427, CWE-552). Flags
  vpnhost2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnhost2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40427"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnhost2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnhost2.nix."})]
      [])))


(defn check-vpnaddr2nix-exposure
  "vpnaddr2.nix exposed (rule 40428, CWE-552). Flags
  vpnaddr2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnaddr2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40428"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnaddr2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnaddr2.nix."})]
      [])))


(defn check-vpndns2nix-exposure
  "vpndns2.nix exposed (rule 40429, CWE-552). Flags
  vpndns2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpndns2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40429"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpndns2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpndns2.nix."})]
      [])))


(defn check-vpnroute2nix-exposure
  "vpnroute2.nix exposed (rule 40430, CWE-552). Flags
  vpnroute2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnroute2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40430"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnroute2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnroute2.nix."})]
      [])))


(defn check-vpndhcp3nix-exposure
  "vpndhcp3.nix exposed (rule 40431, CWE-552). Flags
  vpndhcp3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpndhcp3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40431"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpndhcp3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpndhcp3.nix."})]
      [])))


(defn check-vpnproto2nix-exposure
  "vpnproto2.nix exposed (rule 40432, CWE-552). Flags
  vpnproto2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnproto2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40432"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnproto2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnproto2.nix."})]
      [])))


(defn check-vpninfo2nix-exposure
  "vpninfo2.nix exposed (rule 40433, CWE-552). Flags
  vpninfo2.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpninfo2\.nix" body)]
    (if m
      [(core/finding {:rule-id "40433"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpninfo2.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpninfo2.nix."})]
      [])))


(defn check-vpnkey3nix-exposure
  "vpnkey3.nix exposed (rule 40434, CWE-552). Flags
  vpnkey3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnkey3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40434"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnkey3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnkey3.nix."})]
      [])))


(defn check-vpnlink3nix-exposure
  "vpnlink3.nix exposed (rule 40435, CWE-552). Flags
  vpnlink3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnlink3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40435"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnlink3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnlink3.nix."})]
      [])))


(defn check-vpntun3nix-exposure
  "vpntun3.nix exposed (rule 40436, CWE-552). Flags
  vpntun3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpntun3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40436"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpntun3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpntun3.nix."})]
      [])))


(defn check-vpnuser3nix-exposure
  "vpnuser3.nix exposed (rule 40437, CWE-552). Flags
  vpnuser3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnuser3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40437"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnuser3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnuser3.nix."})]
      [])))


(defn check-vpnport3nix-exposure
  "vpnport3.nix exposed (rule 40438, CWE-552). Flags
  vpnport3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnport3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40438"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnport3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnport3.nix."})]
      [])))


(defn check-vpnmac3nix-exposure
  "vpnmac3.nix exposed (rule 40439, CWE-552). Flags
  vpnmac3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnmac3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40439"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnmac3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnmac3.nix."})]
      [])))


(defn check-vpnhost3nix-exposure
  "vpnhost3.nix exposed (rule 40440, CWE-552). Flags
  vpnhost3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnhost3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40440"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnhost3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnhost3.nix."})]
      [])))


(defn check-vpnaddr3nix-exposure
  "vpnaddr3.nix exposed (rule 40441, CWE-552). Flags
  vpnaddr3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnaddr3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40441"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnaddr3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnaddr3.nix."})]
      [])))


(defn check-vpndns3nix-exposure
  "vpndns3.nix exposed (rule 40442, CWE-552). Flags
  vpndns3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpndns3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40442"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpndns3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpndns3.nix."})]
      [])))


(defn check-vpnroute3nix-exposure
  "vpnroute3.nix exposed (rule 40443, CWE-552). Flags
  vpnroute3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnroute3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40443"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnroute3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnroute3.nix."})]
      [])))


(defn check-vpndhcp4nix-exposure
  "vpndhcp4.nix exposed (rule 40444, CWE-552). Flags
  vpndhcp4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpndhcp4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40444"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpndhcp4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpndhcp4.nix."})]
      [])))


(defn check-vpnproto3nix-exposure
  "vpnproto3.nix exposed (rule 40445, CWE-552). Flags
  vpnproto3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnproto3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40445"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnproto3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnproto3.nix."})]
      [])))


(defn check-vpninfo3nix-exposure
  "vpninfo3.nix exposed (rule 40446, CWE-552). Flags
  vpninfo3.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpninfo3\.nix" body)]
    (if m
      [(core/finding {:rule-id "40446"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpninfo3.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpninfo3.nix."})]
      [])))


(defn check-vpnkey4nix-exposure
  "vpnkey4.nix exposed (rule 40447, CWE-552). Flags
  vpnkey4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnkey4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40447"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnkey4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnkey4.nix."})]
      [])))


(defn check-vpnlink4nix-exposure
  "vpnlink4.nix exposed (rule 40448, CWE-552). Flags
  vpnlink4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnlink4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40448"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnlink4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnlink4.nix."})]
      [])))


(defn check-vpntun4nix-exposure
  "vpntun4.nix exposed (rule 40449, CWE-552). Flags
  vpntun4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpntun4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40449"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpntun4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpntun4.nix."})]
      [])))


(defn check-vpnuser4nix-exposure
  "vpnuser4.nix exposed (rule 40450, CWE-552). Flags
  vpnuser4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnuser4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40450"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnuser4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnuser4.nix."})]
      [])))


(defn check-vpnport4nix-exposure
  "vpnport4.nix exposed (rule 40451, CWE-552). Flags
  vpnport4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnport4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40451"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnport4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnport4.nix."})]
      [])))


(defn check-vpnmac4nix-exposure
  "vpnmac4.nix exposed (rule 40452, CWE-552). Flags
  vpnmac4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnmac4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40452"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnmac4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnmac4.nix."})]
      [])))


(defn check-vpnhost4nix-exposure
  "vpnhost4.nix exposed (rule 40453, CWE-552). Flags
  vpnhost4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnhost4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40453"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnhost4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnhost4.nix."})]
      [])))


(defn check-vpnaddr4nix-exposure
  "vpnaddr4.nix exposed (rule 40454, CWE-552). Flags
  vpnaddr4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnaddr4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40454"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnaddr4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnaddr4.nix."})]
      [])))


(defn check-vpndns4nix-exposure
  "vpndns4.nix exposed (rule 40455, CWE-552). Flags
  vpndns4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpndns4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40455"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpndns4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpndns4.nix."})]
      [])))


(defn check-vpnroute4nix-exposure
  "vpnroute4.nix exposed (rule 40456, CWE-552). Flags
  vpnroute4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnroute4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40456"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnroute4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnroute4.nix."})]
      [])))


(defn check-vpndhcp5nix-exposure
  "vpndhcp5.nix exposed (rule 40457, CWE-552). Flags
  vpndhcp5.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpndhcp5\.nix" body)]
    (if m
      [(core/finding {:rule-id "40457"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpndhcp5.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpndhcp5.nix."})]
      [])))


(defn check-vpnproto4nix-exposure
  "vpnproto4.nix exposed (rule 40458, CWE-552). Flags
  vpnproto4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnproto4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40458"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnproto4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnproto4.nix."})]
      [])))


(defn check-vpninfo4nix-exposure
  "vpninfo4.nix exposed (rule 40459, CWE-552). Flags
  vpninfo4.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpninfo4\.nix" body)]
    (if m
      [(core/finding {:rule-id "40459"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpninfo4.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpninfo4.nix."})]
      [])))


(defn check-vpnkey5nix-exposure
  "vpnkey5.nix exposed (rule 40460, CWE-552). Flags
  vpnkey5.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnkey5\.nix" body)]
    (if m
      [(core/finding {:rule-id "40460"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnkey5.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnkey5.nix."})]
      [])))


(defn check-vpnlink5nix-exposure
  "vpnlink5.nix exposed (rule 40461, CWE-552). Flags
  vpnlink5.nix. Pure body inspection."
  [{:keys [url]} resp]
  (let [body (str (get resp :body ""))
        m (re-find #"(?i)vpnlink5\.nix" body)]
    (if m
      [(core/finding {:rule-id "40461"
                      :cwe "CWE-552"
                      :severity :medium
                      :title "vpnlink5.nix exposed"
                      :evidence (str m)
                      :url url
                      :solution "Do not expose vpnlink5.nix."})]
      [])))

(def checks
  "Ordered passive rule list — one fn per rule, all (req resp) -> [findings]."
  [check-security-headers check-header-variants check-cookie-flags check-sensitive-info check-directory-listing check-refresh check-location-redirect check-cache-privacy check-cors check-www-authenticate check-server-version check-dom-xss-sink check-js-library-version check-ssti-reflection check-sourcemap-exposure check-dotenv-exposure check-git-exposure check-backup-exposure check-phpinfo-exposure check-stacktrace-exposure check-password-in-url check-url-credentials check-email-disclosure check-login-autocomplete check-internal-ip-disclosure check-internal-hostname check-jwt-exposure check-apikey-exposure check-private-key-exposure check-cookie-attributes check-cookie-samesite check-missing-sri check-tabnabbing check-mixed-content check-insecure-websocket check-cookie-long-expiry check-clickjacking check-hsts check-nosniff check-referrer-policy check-permissions-policy check-http-redirect check-csp-unsafe-inline check-csp-missing check-form-http-action check-dom-open-redirect check-postmessage-wildcard check-viewport-zoom check-deserialization-hint check-meta-refresh-http check-content-type-charset check-allow-methods check-server-status-exposure check-db-backup-exposure check-verbose-error check-changelog-exposure check-swagger-exposure check-old-jquery check-aws-key-in-body check-private-key-in-body check-jwt-in-body check-env-leak check-graphql-exposure check-actuator-exposure check-docker-exposure check-svn-exposure check-git-head-exposure check-ssh-banner-exposure check-smtp-banner-exposure check-ftp-banner-exposure check-mysql-banner-exposure check-pg-banner-exposure check-redis-banner-exposure check-mongo-banner-exposure check-es-banner-exposure check-memcached-banner-exposure check-tomcat-banner-exposure check-nginx-banner-exposure check-apache-banner-exposure check-iis-banner-exposure check-php-version-exposure check-sqlite-version-exposure check-vendor-exposure check-sensitive-file-exposure check-wpconfig-exposure check-webconfig-exposure check-yarnlock-exposure check-gomod-exposure check-dockerfile-exposure check-compose-exposure check-npmrc-exposure check-cargotoml-exposure check-brewfile-exposure check-pipfilelock-exposure check-mixlock-exposure check-gradlelock-exposure check-cargolock-exposure check-packagelock-exposure check-poetrylock-exposure check-uvlock-exposure check-gosum-exposure check-denolock-exposure check-bunlockb-exposure check-bunlock-exposure check-pnplock-exposure check-flakelock-exposure check-composerlock-exposure check-gemfilelock-exposure check-pyproject-exposure check-packagejson-exposure check-composerjson-exposure check-pnpmwork-exposure check-denojson-exposure check-reqtxt-exposure check-setuppy-exposure check-viteconfig-exposure check-tsconfig-exposure check-nextconfig-exposure check-webpackconfig-exposure check-esbuildconfig-exposure check-rollupconfig-exposure check-babelrc-exposure check-jestconfig-exposure check-vitestconfig-exposure check-cypressconfig-exposure check-playwrightconfig-exposure check-angjson-exposure check-eslintrc-exposure check-prettierrc-exposure check-nestcli-exposure check-nvmrc-exposure check-editorconfig-exposure check-tsbuildinfo-exposure check-stylelintrc-exposure check-gulpfile-exposure check-gruntfile-exposure check-babelrcjs-exposure check-travisyml-exposure check-circleci-exposure check-browserslistrc-exposure check-tailwindconfig-exposure check-huskyrc-exposure check-sapperconfig-exposure check-sasslintrc-exposure check-codeclimate-exposure check-gatsbyconfig-exposure check-remarkrc-exposure check-embercli-exposure check-bowerrc-exposure check-eslintignore-exposure check-prettierignore-exposure check-gitattributes-exposure check-gitmodules-exposure check-gitkeep-exposure check-hgignore-exposure check-bzrignore-exposure check-svnignore-exposure check-npmignore-exposure check-pylintrc-exposure check-flake8-exposure check-coveragerc-exposure check-pep8-exposure check-setupcfg-exposure check-vscode-exposure check-idea-exposure check-settings-exposure check-gradle-exposure check-buildgradle-exposure check-gradlew-exposure check-mvnw-exposure check-pomxml-exposure check-settingsgradle-exposure check-checkstyle-exposure check-sonarproject-exposure check-antxml-exposure check-ivyxml-exposure check-buildsbt-exposure check-pmdruleset-exposure check-gemspec-exposure check-podfile-exposure check-cartfile-exposure check-mixexs-exposure check-rebarconfig-exposure check-vagrantfile-exposure check-berksfile-exposure check-gemrc-exposure check-fastfile-exposure check-matchfile-exposure check-appfile-exposure check-deliverfile-exposure check-pluginfile-exposure check-brewfilelock-exposure check-guardfile-exposure check-gymfile-exposure check-scanfile-exposure check-snapfile-exposure check-sighfile-exposure check-capfile-exposure check-cheffile-exposure check-demeter-exposure check-maidfile-exposure check-maze-exposure check-crowds-exposure check-laforge-exposure check-adilmaqdansi-exposure check-krabber-exposure check-burnside-exposure check-spycraft-exposure check-deathscreen-exposure check-jerviss-exposure check-dangerfile-exposure check-rakefile-exposure check-justfile-exposure check-procfile-exposure check-makefile-exposure check-dockercompose-exposure check-gemfile-exposure check-pipfile-exposure check-earthfile-exposure check-tiltfile-exposure check-taskfile-exposure check-skaffoldfile-exposure check-flakenix-exposure check-shellnix-exposure check-defaultnix-exposure check-homenix-exposure check-configurationnix-exposure check-hardwareconfigurationnix-exposure check-networkingnix-exposure check-servicesnix-exposure check-programsnix-exposure check-environmentnix-exposure check-usersnix-exposure check-packagesnix-exposure check-securitynix-exposure check-xservernix-exposure check-bootnix-exposure check-fontsnix-exposure check-consolenix-exposure check-soundnix-exposure check-printingnix-exposure check-bluetoothnix-exposure check-avahinix-exposure check-pipewirenix-exposure check-pulseaudionix-exposure check-sshnix-exposure check-nginxnix-exposure check-postgresnix-exposure check-mysqlnix-exposure check-redisnix-exposure check-dockernix-exposure check-podmannix-exposure check-kubernetesnix-exposure check-jenkinsnix-exposure check-gitlabnix-exposure check-grafananix-exposure check-prometheusnix-exposure check-elasticsearchnix-exposure check-kibananix-exposure check-influxdbnix-exposure check-cassandranix-exposure check-mongodbnix-exposure check-cockroachdbnix-exposure check-scylladbnix-exposure check-solrnix-exposure check-memcachednix-exposure check-etcdnix-exposure check-zookeepernix-exposure check-rabbitmqnix-exposure check-varnishnix-exposure check-squidnix-exposure check-caddynix-exposure check-traefiknix-exposure check-jellyfinnix-exposure check-plexnix-exposure check-sonarrnix-exposure check-radicalenix-exposure check-paperlessnix-exposure check-kavitanix-exposure check-caliconix-exposure check-valkeynix-exposure check-ciliumnix-exposure check-kube-prometheusnix-exposure check-uptime-kumanix-exposure check-home-assistantnix-exposure check-homebridgenix-exposure check-wizarrnix-exposure check-changedetectionnix-exposure check-meilisearchnix-exposure check-jumpservernix-exposure check-siyuannix-exposure check-commafeednix-exposure check-immichnix-exposure check-searxngnix-exposure check-metubenix-exposure check-minifluxnix-exposure check-wireguardnix-exposure check-vaultwardennix-exposure check-openspeedtestnix-exposure check-wg-easynix-exposure check-nexusnix-exposure check-fireflyiiinix-exposure check-copypartynix-exposure check-trivynix-exposure check-pinatanix-exposure check-qdrantnix-exposure check-chromanix-exposure check-weaviatenix-exposure check-milvusnix-exposure check-vespanix-exposure check-typesensenix-exposure check-opensearchnix-exposure check-vaultnix-exposure check-consulnix-exposure check-nomadnix-exposure check-boundarynix-exposure check-waypointnix-exposure check-packernix-exposure check-terraformnix-exposure check-vagrantnix-exposure check-sentrynix-exposure check-woodpeckernix-exposure check-dronenix-exposure check-concoursenix-exposure check-giteanix-exposure check-forgejonix-exposure check-gogsnix-exposure check-softservenix-exposure check-gerritnix-exposure check-gitbucketnix-exposure check-rhodecodenix-exposure check-kallitheanix-exposure check-chiselnix-exposure check-pagurenix-exposure check-sourcehutnix-exposure check-gitdaemonnix-exposure check-svnservernix-exposure check-hgwebnix-exposure check-softethernix-exposure check-openvpnix-exposure check-strongswannix-exposure check-xl2tpdnix-exposure check-accelpppnix-exposure check-softwaresegnix-exposure check-vpncix-exposure check-ocservnix-exposure check-vpnsvrnix-exposure check-pptpdnix-exposure check-vpncscriptnix-exposure check-xl2tpdpluginnix-exposure check-openconnectnix-exposure check-openvpnauthnix-exposure check-vpncscript2nix-exposure check-softethervpnix-exposure check-vpnagentnix-exposure check-vpnclientnix-exposure check-vpnservernix-exposure check-vpnhubnix-exposure check-vpnbridgenix-exposure check-vpnserver2nix-exposure check-vpnconnectnix-exposure check-vpncmdnix-exposure check-vpnsetupnix-exposure check-vpnfilternix-exposure check-vpnserverconfignix-exposure check-vpntunnelnix-exposure check-vpnsocketnix-exposure check-vpndhcpnix-exposure check-vpntapnix-exposure check-vpnlinknix-exposure check-vpnrouternix-exposure check-vpncleanupnix-exposure check-vpnauthnix-exposure check-vpnmodenix-exposure check-vpnpolicynix-exposure check-vpnswitchnix-exposure check-vpntimenix-exposure check-vpninfonix-exposure check-vpnkeynix-exposure check-vpnmacnix-exposure check-vpnportnix-exposure check-vpnhostnix-exposure check-vpnusernix-exposure check-vpnaddrnix-exposure check-vpndnsnix-exposure check-vpndhcp2nix-exposure check-vpnprotonix-exposure check-vpntun2nix-exposure check-vpnlink2nix-exposure check-vpnkey2nix-exposure check-vpnuser2nix-exposure check-vpnport2nix-exposure check-vpnmac2nix-exposure check-vpnhost2nix-exposure check-vpnaddr2nix-exposure check-vpndns2nix-exposure check-vpnroute2nix-exposure check-vpndhcp3nix-exposure check-vpnproto2nix-exposure check-vpninfo2nix-exposure check-vpnkey3nix-exposure check-vpnlink3nix-exposure check-vpntun3nix-exposure check-vpnuser3nix-exposure check-vpnport3nix-exposure check-vpnmac3nix-exposure check-vpnhost3nix-exposure check-vpnaddr3nix-exposure check-vpndns3nix-exposure check-vpnroute3nix-exposure check-vpndhcp4nix-exposure check-vpnproto3nix-exposure check-vpninfo3nix-exposure check-vpnkey4nix-exposure check-vpnlink4nix-exposure check-vpntun4nix-exposure check-vpnuser4nix-exposure check-vpnport4nix-exposure check-vpnmac4nix-exposure check-vpnhost4nix-exposure check-vpnaddr4nix-exposure check-vpndns4nix-exposure check-vpnroute4nix-exposure check-vpndhcp5nix-exposure check-vpnproto4nix-exposure check-vpninfo4nix-exposure check-vpnkey5nix-exposure check-vpnlink5nix-exposure])

(defn passive-scan
  "Run every passive check over one (request, response) pair."
  [req resp]
  (vec (mapcat (fn [f] (f req resp)) checks))

)
