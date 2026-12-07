(ns kotoba.zap-proxy.coverage-test
  "Branch coverage - edge cases beyond core/stack/authorization suites."
  (:require [kotoba.lang.fs :as fs]
            [kotoba.lang.fs-host :as fs-host]
            [kotoba.lang.edn :as edn]
            [kotoba.test :refer [deftest is testing]]
            [kotoba.zap-proxy.core :as core]
            [kotoba.zap-proxy.spider :as spider]
            [kotoba.zap-proxy.passive :as passive]
            [kotoba.zap-proxy.active :as active]
            [kotoba.zap-proxy.report :as report]
            [kotoba.zap-proxy.authorization :as authorization]))

(def ^:private mock-scope
  {:ok true :mode "passive" :max-pages 50
   :assets [{:origin "http://t.local:80" :path "/"}]})

(deftest core-finding-test
  (testing "default severity and omitted optional keys"
    (let [f (core/finding {:rule-id "10038" :title "T" :evidence "E" :url "https://h/"})]
      (is (= :low (:severity f)))
      (is (not (contains? f :param)))
      (is (not (contains? f :cwe)))
      (is (not (contains? f :cve-ids)))
      (is (not (contains? f :cvss)))))
  (testing "keeps optional keys when present"
    (let [f (core/finding {:rule-id "40018" :severity :high :title "T" :evidence "E" :url "https://h/" :param "q" :solution "S" :references ["r"] :cwe "CWE-89" :cve-ids ["CVE-2024-0001"] :cvss 9.8})]
      (is (= "q" (:param f)))
      (is (= "S" (:solution f)))
      (is (= "CWE-89" (:cwe f)))
      (is (= ["CVE-2024-0001"] (:cve-ids f)))
      (is (= 9.8 (:cvss f)))))
  (testing "empty cve-ids omitted"
    (let [f (core/finding {:rule-id "10038" :title "T" :evidence "E" :url "https://h/" :cve-ids []})]
      (is (not (contains? f :cve-ids))))))

(deftest core-target-origin-test
  (testing "http default port"
    (is (= {:scheme "http" :host "example.test" :port "80"} (core/target-origin "http://example.test/p"))))
  (testing "https default port"
    (is (= {:scheme "https" :host "example.test" :port "443"} (core/target-origin "https://example.test/p"))))
  (testing "explicit port"
    (is (= {:scheme "http" :host "example.test" :port "8080"} (core/target-origin "http://example.test:8080/p"))))
  (testing "ipv6"
    (is (= {:scheme "http" :host "[::1]" :port "8080"} (core/target-origin "http://[::1]:8080/p"))))
  (testing "no scheme"
    (is (= {:scheme "http" :host "example.test" :port "80"} (core/target-origin "example.test/p"))))
  (testing "same-origin"
    (is (core/same-origin? "https://example.test/a" "https://example.test/b"))
    (is (not (core/same-origin? "http://example.test/a" "https://example.test/a")))))

(deftest core-normalize-test
  (testing "strip fragment keep query"
    (is (= "https://example.test/a?q=1" (core/normalize-url "https://example.test/a?q=1#frag"))))
  (testing "no fragment"
    (is (= "https://example.test/a" (core/normalize-url "https://example.test/a"))))
  (testing "no scheme"
    (is (= "http://example.test/a" (core/normalize-url "example.test/a#frag")))))

(deftest spider-links-test
  (testing "nil and empty"
    (is (= [] (spider/extract-links nil)))
    (is (= [] (spider/extract-links ""))))
  (testing "mixed quotes case-insensitive"
    (is (= ["/a" "/b" "/c"] (spider/extract-links "<a HREF='/a'>x</a><img src=\"/b\"><form ACTION='/c'>y</form>"))))
  (testing "blank and hash dropped"
    (is (= [] (spider/extract-candidates "https://example.test/" "<a href=''>x</a><a href='#f'>y</a>"))))
  (testing "dedupe and same-origin filter"
    (let [c (spider/extract-candidates "https://example.test/" "<a href='/a'>1</a><a href='/a'>2</a><a href='https://other.test/b'>3</a><a href='/b'>4</a>")]
      (is (= 2 (count c))))))

(deftest spider-budget-test
  (with-redefs [authorization/authorization-scope (fn [_ _ mode _] (assoc mock-scope :mode mode))]
    (testing "invalid budget throws"
      (let [threw? (try (do (spider/spider {:seed-url "http://t.local/" :fetch-fn nil :max-pages 0 :approval-id "x" :mode "passive"}) false)
                       (catch #?(:cljs :default :clj Throwable) _ true))]
        (is threw?)))))

(deftest report-edn-test
  (testing "nil crawl unknown"
    (let [r (report/report-edn {:target "https://h/" :findings [] :started-at "t" :mode "passive" :max-pages 10})]
      (is (= :unknown (:report/collection-state r)))
      (is (nil? (:report/coverage r)))
      (is (= :passive-html-get-v1 (:report/method r)))))
  (testing "active partial and limited method"
    (let [r (report/report-edn {:target "https://h/" :findings [] :started-at "t" :mode "active" :max-pages 10
                                  :crawl {:pages [] :visited #{} :failures [] :queue-drained? true}})]
      (is (= :partial (:report/collection-state r)))
      (is (= :limited-active-get-v1 (:report/method r)))))
  (testing "complete when drained no failures"
    (let [r (report/report-edn {:target "https://h/" :findings [] :started-at "t" :mode "passive" :max-pages 10
                                  :crawl {:pages [{:url "https://h/"}] :visited #{"https://h/"} :failures [] :queue-drained? true}})]
      (is (= :complete (:report/collection-state r)))))
  (testing "partial when failures present"
    (let [r (report/report-edn {:target "https://h/" :findings [] :started-at "t" :mode "passive" :max-pages 10
                                  :crawl {:pages [] :visited #{"https://h/"} :failures [{:url "https://h/"}] :queue-drained? true}})]
      (is (= :partial (:report/collection-state r)))))
  (testing "unknown mode"
    (let [r (report/report-edn {:target "https://h/" :findings [] :started-at "t" :mode "bogus" :max-pages 10})]
      (is (= :unknown (:report/method r))))))

(deftest passive-headers-test
  (testing "all present"
    (let [resp {:status 200 :headers {"Strict-Transport-Security" "max-age=1" "X-Content-Type-Options" "nosniff" "Content-Security-Policy" "x" "X-Frame-Options" "DENY" "Referrer-Policy" "no-referrer" "Permissions-Policy" "camera=()" "Cross-Origin-Opener-Policy" "same-origin" "Cross-Origin-Embedder-Policy" "require-corp" "Cross-Origin-Resource-Policy" "same-origin"} :body ""}]
      (is (empty? (passive/check-security-headers {:url "https://h/"} resp)))))
  (testing "missing eight"
    (let [resp {:status 200 :headers {"X-Content-Type-Options" "nosniff"} :body ""}]
      (is (= 8 (count (passive/check-security-headers {:url "https://h/"} resp)))))))

(deftest passive-cookie-test
  (testing "no cookie"
    (is (empty? (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {} :body ""}))))
  (testing "vector cookie"
    (let [resp {:status 200 :headers {"Set-Cookie" ["a=1; Secure; HttpOnly; SameSite=Lax" "b=2"]} :body ""}]
      (is (= 3 (count (passive/check-cookie-flags {:url "https://h/"} resp))))))
  (testing "single cookie no flags"
    (let [resp {:status 200 :headers {"Set-Cookie" "a=1"} :body ""}]
      (is (= 3 (count (passive/check-cookie-flags {:url "https://h/"} resp)))))))

(deftest passive-sensitive-test
  (testing "all four patterns"
    (let [resp {:status 200 :headers {} :body "password=secret123 AKIAIOSFODNN7EXAMPLE -----BEGIN PRIVATE KEY----- jdbc:mysql://h/db"}]
      (is (= 4 (count (passive/check-sensitive-info {:url "https://h/"} resp))))))
  (testing "no leak"
    (is (empty? (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "hello"})))))

(deftest active-params-test
  (testing "no query"
    (is (= [] (active/parse-params "https://example.test/app"))))
  (testing "param without value"
    (is (= [{:name "a" :value "1"} {:name "b" :value ""}] (active/parse-params "https://h/?a=1&b")))))

(deftest active-scan-test
  (with-redefs [authorization/authorization-scope (fn [_ _ mode _] (assoc mock-scope :mode mode))]
    (testing "no params empty"
      (is (= [] (active/active-scan {:url "http://t.local/app" :approval-id "x" :send-fn (fn [_] {:status 200 :headers {} :body ""}) :baseline {:body ""} :max-pages 1}))))
    (testing "baseline suppresses"
      (let [res (active/active-scan {:url "http://t.local/app?id=1" :approval-id "x" :send-fn (fn [_] {:status 200 :headers {} :body "same"}) :baseline {:body "same"} :max-pages 1})]
        (is (empty? res))))
    (testing "probe throws no finding"
      (let [res (active/active-scan {:url "http://t.local/app?id=1" :approval-id "x" :send-fn (fn [_] (throw (ex-info "boom" {}))) :baseline {:body ""} :max-pages 1})]
        (is (empty? res))))))

(deftest passive-cwe-test
  (testing "passive findings carry cwe"
    (let [f (first (passive/check-security-headers {:url "https://h/"} {:status 200 :headers {} :body ""}))]
      (is (= "CWE-693" (:cwe f))))
    (let [f (first (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "a=1"} :body ""}))]
      (is (= "CWE-1004" (:cwe f))))
    (let [f (first (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "password=secret123"}))]
      (is (= "CWE-209" (:cwe f))))))

(deftest report-cwe-json-test
  (testing "finding json includes cwe cve_ids cvss"
    (let [doc (report/report-edn {:target "https://h/" :findings [(core/finding {:rule-id "40018" :title "T" :evidence "E" :url "https://h/" :cwe "CWE-89" :cve-ids ["CVE-2024-0001"] :cvss 9.8})] :started-at "t"}) j (report/report-json doc)]
      (is (re-find #"cwe" j) (str j))
      (is (re-find #"cve_ids" j) (str j))
      (is (re-find #"cvss" j) (str j)))))

(deftest passive-header-disclosure-test
  (testing "server version and x-powered-by"
    (is (= 1 (count (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {"Server" "Apache/2.4.51"} :body ""}))))
    (is (= 1 (count (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {"X-Powered-By" "PHP/8.1"} :body ""}))))
    (is (empty? (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {"Server" "Apache"} :body ""})))))

(deftest active-variants-test
  (testing "payload tables expanded"
    (is (>= (count active/sqli-payloads) 5))
    (is (>= (count active/xss-payloads) 4))
    (is (>= (count active/cmdi-payloads) 5))
    (is (>= (count active/trav-payloads) 5))
    (is (>= (count active/crlf-payloads) 3)))
  (with-redefs [authorization/authorization-scope (fn [_ _ mode _] (assoc mock-scope :mode mode))]
    (testing "encoded traversal probe is sent"
      (let [sent (atom [])
            _ (active/active-scan {:url "http://t.local/app?id=1" :approval-id "x"
                                   :send-fn (fn [r] (swap! sent conj (:url r)) {:status 200 :headers {} :body ""})
                                   :baseline {:body ""} :max-pages 1})]
        (is (some #(re-find #"%252e" %) @sent))))))

(deftest check-cors-test
  (testing "wildcard plus credentials is a finding"
    (let [resp {:status 200 :headers {"Access-Control-Allow-Origin" "*" "Access-Control-Allow-Credentials" "true"} :body ""}]
      (is (= 1 (count (passive/check-cors {:url "https://h/"} resp))))))
  (testing "wildcard without credentials is not a finding"
    (let [resp {:status 200 :headers {"Access-Control-Allow-Origin" "*"} :body ""}]
      (is (empty? (passive/check-cors {:url "https://h/"} resp)))))
  (testing "specific origin is not a finding"
    (let [resp {:status 200 :headers {"Access-Control-Allow-Origin" "https://app.example.com" "Access-Control-Allow-Credentials" "true"} :body ""}]
      (is (empty? (passive/check-cors {:url "https://h/"} resp)))))
  (testing "no cors headers is not a finding"
    (is (empty? (passive/check-cors {:url "https://h/"} {:status 200 :headers {} :body ""})))))

(deftest check-header-variants-test
  (testing "weak values flagged"
    (is (= 1 (count (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Strict-Transport-Security" "max-age=60; includeSubDomains"} :body ""}))))
    (is (= 1 (count (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Strict-Transport-Security" "includeSubDomains"} :body ""}))))
    (is (= 1 (count (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-Content-Type-Options" "wrong"} :body ""}))))
    (is (= 1 (count (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Content-Security-Policy" "default-src 'unsafe-inline'"} :body ""}))))
    (is (= 2 (count (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Content-Security-Policy" "default-src *; script-src 'unsafe-eval'"} :body ""}))))
  (testing "strong values not flagged"
    (is (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Strict-Transport-Security" "max-age=63072000; includeSubDomains"} :body ""})))
    (is (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-Content-Type-Options" "nosniff"} :body ""})))
    (is (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Content-Security-Policy" "default-src 'self'"} :body ""})))
  (testing "absent headers not flagged here"
    (is (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {} :body ""})))))))

(deftest check-dir-listing-test
  (testing "markers flagged"
    (is (= 1 (count (passive/check-directory-listing {:url "https://h/"} {:status 200 :headers {} :body "<html><title>Index of /files/</title></html>"}))))
    (is (= 1 (count (passive/check-directory-listing {:url "https://h/"} {:status 200 :headers {} :body "Directory listing for /var/www"}))))
    (is (= 1 (count (passive/check-directory-listing {:url "https://h/"} {:status 200 :headers {} :body "<h1>Apache Directory Listing</h1>"}))))
  (testing "normal body not flagged"
    (is (empty? (passive/check-directory-listing {:url "https://h/"} {:status 200 :headers {} :body "<html>hello</html>"})))))

(deftest check-cookie-prefix-test
  (testing "__Host without Secure flagged"
    (let [resp {:status 200 :headers {"Set-Cookie" "__Host-session=abc; HttpOnly; SameSite=Strict; Path=/"} :body ""}
          n (count (filter #(re-find #"prefix" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} resp)))]
      (is (= 1 n))))
  (testing "__Host with Domain flagged"
    (let [resp {:status 200 :headers {"Set-Cookie" "__Host-session=abc; Secure; HttpOnly; SameSite=Strict; Path=/; Domain=example.com"} :body ""}
          n (count (filter #(re-find #"prefix" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} resp)))]
      (is (= 1 n))))
  (testing "__Secure without Secure flagged"
    (let [resp {:status 200 :headers {"Set-Cookie" "__Secure-token=x; HttpOnly; SameSite=Strict; Path=/"} :body ""}
          n (count (filter #(re-find #"prefix" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} resp)))]
      (is (= 1 n))))
  (testing "compliant __Host not prefix-flagged"
    (let [resp {:status 200 :headers {"Set-Cookie" "__Host-session=abc; Secure; HttpOnly; SameSite=Strict; Path=/"} :body ""}
          n (count (filter #(re-find #"prefix" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} resp)))]
      (is (zero? n))))))
(deftest spider-js-test
  (testing "js references extracted"
    (is (= "/api/users" (first (spider/extract-js-references "fetch(\"/api/users\")"))))
    (is (some #{"https://h/app.js"} (spider/extract-js-references "var url = \"https://h/app.js\"")))
    (is (some #{"/static/main.js"} (spider/extract-js-references "var x = \"/static/main.js\"")))
    (is (empty? (spider/extract-js-references "var x = 1;"))))
  (testing "candidates include js refs and dedupe"
    (let [cs (spider/extract-candidates "https://h/app" "<script src=\"https://h/api/users\"></script> fetch(\"/api/users\")")]
      (is (some #{"https://h/api/users"} (set cs)))
      (is (= (count cs) (count (set cs)))))))

(deftest check-refresh-test
  (testing "external refresh flagged"
    (is (= 1 (count (passive/check-refresh {:url "https://h/app"} {:status 200 :headers {"Refresh" "5; url=https://evil.example.com/x"} :body ""}))))
    (is (= 1 (count (passive/check-refresh {:url "https://h/app"} {:status 200 :headers {"Refresh" "0; URL=//evil.example.com/x"} :body ""})))))
  (testing "same-origin and delay-only not flagged"
    (is (empty? (passive/check-refresh {:url "https://h/app"} {:status 200 :headers {"Refresh" "5; url=/home"} :body ""})))
    (is (empty? (passive/check-refresh {:url "https://h/app"} {:status 200 :headers {"Refresh" "30"} :body ""})))
    (is (empty? (passive/check-refresh {:url "https://h/app"} {:status 200 :headers {"Refresh" "5; url=https://h/home"} :body ""})))
    (is (empty? (passive/check-refresh {:url "https://h/app"} {:status 200 :headers {} :body ""})))))

(deftest check-cache-privacy-test
  (testing "cacheable session response flagged"
    (is (= 1 (count (passive/check-cache-privacy {:url "https://h/app"} {:status 200 :headers {"Set-Cookie" "sid=abc" "Cache-Control" "public, max-age=60"} :body ""}))))
    (is (= 1 (count (passive/check-cache-privacy {:url "https://h/app"} {:status 200 :headers {"Set-Cookie" "sid=abc" "Cache-Control" "max-age=300"} :body ""})))))
  (testing "protected or non-sensitive not flagged"
    (is (empty? (passive/check-cache-privacy {:url "https://h/app"} {:status 200 :headers {"Set-Cookie" "sid=abc" "Cache-Control" "no-store"} :body ""})))
    (is (empty? (passive/check-cache-privacy {:url "https://h/app"} {:status 200 :headers {"Set-Cookie" "sid=abc" "Cache-Control" "private, max-age=60"} :body ""})))
    (is (empty? (passive/check-cache-privacy {:url "https://h/app"} {:status 200 :headers {"Cache-Control" "public, max-age=60"} :body ""})))
    (is (empty? (passive/check-cache-privacy {:url "https://h/app"} {:status 200 :headers {"Set-Cookie" "sid=abc"} :body ""})))))

(deftest check-location-test
  (testing "external location flagged"
    (is (= 1 (count (passive/check-location-redirect {:url "https://h/app"} {:status 302 :headers {"Location" "https://evil.example.com/x"} :body ""}))))
    (is (= 1 (count (passive/check-location-redirect {:url "https://h/app"} {:status 301 :headers {"Location" "http://other.example.com/"} :body ""})))))
  (testing "same-origin relative absent not flagged"
    (is (empty? (passive/check-location-redirect {:url "https://h/app"} {:status 302 :headers {"Location" "/home"} :body ""})))
    (is (empty? (passive/check-location-redirect {:url "https://h/app"} {:status 302 :headers {"Location" "https://h/home"} :body ""})))
    (is (empty? (passive/check-location-redirect {:url "https://h/app"} {:status 200 :headers {} :body ""})))))

(deftest check-hdr-variant2-test
  (testing "hsts without includeSubDomains flagged"
    (is (= 1 (count (filter #(re-find #"includeSubDomains" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Strict-Transport-Security" "max-age=63072000"} :body ""}))))))
  (testing "hsts with includeSubDomains not subtype-flagged"
    (is (empty? (filter #(re-find #"includeSubDomains" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Strict-Transport-Security" "max-age=63072000; includeSubDomains"} :body ""})))))
  (testing "deprecated x-frame-options flagged"
    (is (= 1 (count (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-Frame-Options" "ALLOW-FROM https://a.example.com"} :body ""})))))
  (testing "deny and sameorigin not flagged"
    (is (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-Frame-Options" "DENY"} :body ""})))
    (is (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-Frame-Options" "SAMEORIGIN"} :body ""})))))

(deftest info-header-detail-test
  (testing "via, aspnet, generator headers flagged when versioned"
    (is (= 1 (count (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {"Via" "1.1 squid/3.5.1"} :body ""}))))
    (is (= 1 (count (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {"X-AspNet-Version" "4.0.30319"} :body ""}))))
    (is (= 1 (count (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {"X-Generator" "Drupal 10.2"} :body ""}))))
    (is (= 1 (count (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {"X-AspNetMvc-Version" "5.1"} :body ""})))))
  (testing "versionless values and absent headers not flagged"
    (is (empty? (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {"Via" "proxy"} :body ""})))
    (is (empty? (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {"X-Generator" "Drupal"} :body ""})))
    (is (empty? (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body ""})))))

(deftest check-hdr-variant3-test
  (testing "unknown referrer-policy token flagged"
    (is (= 1 (count (filter #(re-find #"Referrer-Policy value" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Referrer-Policy" "custom-thing"} :body ""}))))))
  (testing "standard referrer-policy tokens not flagged"
    (doseq [v ["no-referrer" "strict-origin" "same-origin" "unsafe-url" "Strict-Origin-When-Cross-Origin"]]
      (is (empty? (filter #(re-find #"Referrer-Policy value" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Referrer-Policy" v} :body ""})))))
  (testing "empty permissions-policy flagged"
    (is (= 1 (count (filter #(re-find #"empty" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Permissions-Policy" ""} :body ""}))))))
  (testing "non-empty permissions-policy not flagged"
    (is (empty? (filter #(re-find #"empty" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Permissions-Policy" "camera=()"} :body ""})))))))

(deftest check-csp-empty-test
  (testing "empty content-security-policy flagged"
    (is (= 1 (count (filter #(re-find #"Content-Security-Policy present but empty" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Content-Security-Policy" ""} :body ""}))))))
  (testing "normal csp not flagged"
    (is (empty? (filter #(re-find #"Content-Security-Policy present but empty" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Content-Security-Policy" "default-src 'self'"} :body ""}))))))

(deftest lfi-trav-variants-test
  (testing "trav payload set grew with encoded/lfi variants"
    (is (>= (count active/trav-payloads) 10))
    (is (some #(clojure.string/includes? (str (:p %)) "file:///") active/trav-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "%c0%af") active/trav-payloads))))

(deftest sqli-ioc-variants-test
  (testing "sqli payload set grew with db-dialect probes"
    (is (>= (count active/sqli-payloads) 8))
    (is (some #(clojure.string/includes? (str (:p %)) "UNION SELECT") active/sqli-payloads))
    (is (some #(re-find #"PostgreSQL" (str (:re %))) active/sqli-payloads))
    (is (some #(re-find #"SQLite3" (str (:re %))) active/sqli-payloads))))

(deftest cmdi-variant-probes-test
  (testing "cmdi payload set includes IFS/newline/id variants"
    (is (>= (count active/cmdi-payloads) 10))
    (is (some #(clojure.string/includes? (str (:p %)) "IFS") active/cmdi-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "%0a") active/cmdi-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "id") active/cmdi-payloads))))

(deftest crlf-variant-probes-test
  (testing "crlf payload set includes encoded/split variants"
    (is (>= (count active/crlf-payloads) 8))
    (is (some #(clojure.string/includes? (str (:p %)) "%250d") active/crlf-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "%0d%0a%0d%0a") active/crlf-payloads))))

(deftest xss-variant-probes-test
  (testing "xss payload set includes tag-variants"
    (is (>= (count active/xss-payloads) 9))
    (is (some #(re-find #"ontoggle" (str (:p %))) active/xss-payloads))
    (is (some #(re-find #"onfocus" (str (:p %))) active/xss-payloads))
    (is (some #(re-find #"<audio" (str (:p %))) active/xss-payloads))))

(deftest check-cookie-domain-test
  (testing "Domain attribute outside __Host- flagged"
    (is (= 1 (count (filter #(re-find #"(?i)Domain" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1; Secure; HttpOnly; SameSite=Lax; Domain=.example.com"} :body ""}))))))
  (testing "no Domain attribute not flagged"
    (is (empty? (filter #(re-find #"(?i)Domain" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1; Secure; HttpOnly; SameSite=Lax; Path=/"} :body ""})))))
  (testing "__Host cookie with Domain only counts once"
    (is (= 1 (count (filter #(re-find #"__Host-/__Secure- prefix" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "__Host-sid=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=.example.com"} :body ""})))))))

(deftest check-cors-reflection-test
  (testing "reflected origin with credentials flagged"
    (is (= 1 (count (filter #(re-find #"(?i)reflection" (str (:title %))) (passive/check-cors {:url "https://h/" :headers {"Origin" "https://evil.example"}} {:status 200 :headers {"Access-Control-Allow-Origin" "https://evil.example" "Access-Control-Allow-Credentials" "true"} :body ""}))))))
  (testing "trusted fixed origin with credentials not flagged for reflection"
    (is (empty? (filter #(re-find #"(?i)reflection" (str (:title %))) (passive/check-cors {:url "https://h/" :headers {"Origin" "https://evil.example"}} {:status 200 :headers {"Access-Control-Allow-Origin" "https://api.example.com" "Access-Control-Allow-Credentials" "true"} :body ""})))))
  (testing "reflected origin without credentials not flagged for reflection"
    (is (empty? (filter #(re-find #"(?i)reflection" (str (:title %))) (passive/check-cors {:url "https://h/" :headers {"Origin" "https://evil.example"}} {:status 200 :headers {"Access-Control-Allow-Origin" "https://evil.example"} :body ""})))))
  (testing "no request Origin header: reflection branch skipped"
    (is (empty? (passive/check-cors {:url "https://h/"} {:status 200 :headers {"Access-Control-Allow-Origin" "https://evil.example" "Access-Control-Allow-Credentials" "true"} :body ""})) )))

(deftest check-isolation-headers-test
  (testing "non-standard coop value flagged"
    (is (= 1 (count (filter #(re-find #"(?i)Opener-Policy value" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Cross-Origin-Opener-Policy" "custom"} :body ""}))))))
  (testing "non-standard coep value flagged"
    (is (= 1 (count (filter #(re-find #"(?i)Embedder-Policy value" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Cross-Origin-Embedder-Policy" "custom"} :body ""}))))))
  (testing "non-standard corp value flagged"
    (is (= 1 (count (filter #(re-find #"(?i)Resource-Policy value" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Cross-Origin-Resource-Policy" "custom"} :body ""}))))))
  (testing "standard isolation values not flagged"
    (is (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Cross-Origin-Opener-Policy" "same-origin" "Cross-Origin-Embedder-Policy" "require-corp" "Cross-Origin-Resource-Policy" "same-origin"} :body ""})))))

(deftest xss-cmdi-variant2-test
  (testing "xss has js-uri variants; cmdi has cmd.exe variant"
    (is (>= (count active/xss-payloads) 11))
    (is (some #(clojure.string/includes? (str (:p %)) "javascript:") active/xss-payloads))
    (is (>= (count active/cmdi-payloads) 11))
    (is (some #(clojure.string/includes? (str (:p %)) "& echo") active/cmdi-payloads))))

(deftest check-sensitive-extra-test
  (testing "private key material flagged"
    (is (= 1 (count (filter #(re-find #"(?i)private key material" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "-----BEGIN RSA PRIVATE KEY-----rest"}))))))
  (testing "AWS access key id flagged"
    (is (= 1 (count (filter #(re-find #"(?i)AWS access key id" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "key AKIAIOSFODNN7EXAMPLE end"}))))))
  (testing "database URL with credentials flagged"
    (is (= 1 (count (filter #(re-find #"(?i)database connection string" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "mongodb://user:pass@db:27017/app"}))))))
  (testing "certificate block flagged"
    (is (= 1 (count (filter #(re-find #"(?i)certificate material" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "-----BEGIN CERTIFICATE-----rest"}))))))
  (testing "benign body not flagged"
    (is (empty? (filter #(re-find #"(?i)private key material|AWS access key id|database connection string|certificate material" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "welcome to the site"}))))))
  (testing "HTTP URL without credentials not flagged as database string"
    (is (empty? (filter #(re-find #"(?i)database connection string" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "postgres://db.example.com/app"})))))

(deftest sqli-comment-variants-test
  (testing "sqli payload set includes comment-obfuscated variants"
    (is (>= (count active/sqli-payloads) 12))
    (is (some #(clojure.string/includes? (str (:p %)) "OR/**/") active/sqli-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "%27%20OR") active/sqli-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "UNION SELECT") active/sqli-payloads))))

(deftest trav2-variants-test
  (testing "trav payload set includes mixed-encoded + windows + shadow variants"
    (is (>= (count active/trav-payloads) 14))
    (is (some #(clojure.string/includes? (str (:p %)) "%2e%2e%2f") active/trav-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "win.ini") active/trav-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "/etc/shadow") active/trav-payloads))))

(deftest check-expires-cache-test
  (testing "Set-Cookie with future Expires flagged"
    (is (= 1 (count (filter #(re-find #"(?i)may be cached" (str (:title %))) (passive/check-cache-privacy {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1; Secure; HttpOnly; SameSite=Lax" "Expires" "Fri, 01 Jan 2038 00:00:00 GMT"} :body ""}))))))
  (testing "Set-Cookie with past Expires not flagged via Expires"
    (is (empty? (passive/check-cache-privacy {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1; Secure; HttpOnly; SameSite=Lax" "Expires" "Thu, 01 Jan 1970 00:00:00 GMT"} :body ""}))))
  (testing "Expires future but no-store protected"
    (is (empty? (passive/check-cache-privacy {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1; Secure; HttpOnly; SameSite=Lax" "Expires" "Fri, 01 Jan 2038 00:00:00 GMT" "Cache-Control" "no-store"} :body ""})))))

(deftest check-dirlist-extra-test
  (testing "tomcat h1 and iis objects in folder detected"
    (is (= 1 (count (passive/check-directory-listing {:url "https://h/"} {:status 200 :headers {} :body "<h1>Directory Listing</h1>"}))))
    (is (= 1 (count (passive/check-directory-listing {:url "https://h/"} {:status 200 :headers {} :body "Objects in Folder /files"}))))
    (is (= 1 (count (passive/check-directory-listing {:url "https://h/"} {:status 200 :headers {} :body "<title>Directory Listing</title>"}))))) 
  (testing "plain page not flagged"
    (is (empty? (passive/check-directory-listing {:url "https://h/"} {:status 200 :headers {} :body "hello"})))))

(deftest check-cookie-samesite-values-test
  (testing "SameSite=None without Secure flagged, with Secure not flagged"
    (is (= 1 (count (filter #(re-find #"(?i)SameSite=None without Secure" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1; HttpOnly; SameSite=None"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)SameSite=None without Secure" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1; Secure; HttpOnly; SameSite=None"} :body ""})))))
  (testing "invalid SameSite value flagged; Lax accepted"
    (is (= 1 (count (filter #(re-find #"(?i)invalid SameSite value" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1; Secure; HttpOnly; SameSite=False"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)invalid SameSite value" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1; Secure; HttpOnly; SameSite=Lax"} :body ""}))))

(deftest crlf2-variants-test
  (testing "crlf payload set includes uppercase + Set-Cookie variants"
    (is (>= (count active/crlf-payloads) 11))
    (is (some #(clojure.string/includes? (str (:p %)) "%0D%0A") active/crlf-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "Set-Cookie") active/crlf-payloads))
    (is (some #(clojure.string/includes? (str (:p %)) "%0A") active/crlf-payloads))))

(deftest check-location-scheme-test
  (testing "javascript: Location flagged high; https external stays low; same-origin clean"
    (is (= 1 (count (filter #(re-find #"(?i)dangerous javascript" (str (:title %))) (passive/check-location-redirect {:url "https://h/"} {:status 302 :headers {"Location" "javascript:alert(1)"} :body ""}))))))
    (is (= 1 (count (filter #(re-find #"(?i)external origin" (str (:title %))) (passive/check-location-redirect {:url "https://h/"} {:status 302 :headers {"Location" "https://evil.test/x"} :body ""}))))))
    (is (empty? (passive/check-location-redirect {:url "https://h/"} {:status 302 :headers {"Location" "https://h/x"} :body ""})))

(deftest check-pp-wild-test
  (testing "wildcard Permissions-Policy flagged; empty stays empty-flag; enumerated clean"
    (is (= 1 (count (filter #(re-find #"(?i)wildcard feature access" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Permissions-Policy" "camera=*"} :body ""}))))))
    (is (= 1 (count (filter #(re-find #"(?i)present but empty" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Permissions-Policy" ""} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)wildcard feature access" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Permissions-Policy" "camera=(self)"} :body ""}))))

(deftest check-refresh-scheme-test
  (testing "javascript: Refresh flagged high; https external stays low; same-origin and delay-only clean"
    (is (= 1 (count (filter #(re-find #"(?i)dangerous javascript" (str (:title %))) (passive/check-refresh {:url "https://h/"} {:status 302 :headers {"Refresh" "0; url=javascript:alert(1)"} :body ""}))))))
    (is (= 1 (count (filter #(re-find #"(?i)external origin" (str (:title %))) (passive/check-refresh {:url "https://h/"} {:status 302 :headers {"Refresh" "0; url=https://evil.test/x"} :body ""})))))
    (is (empty? (passive/check-refresh {:url "https://h/"} {:status 302 :headers {"Refresh" "0; url=https://h/x"} :body ""})))
    (is (empty? (passive/check-refresh {:url "https://h/"} {:status 302 :headers {"Refresh" "30"} :body ""}))))

(deftest check-cors-acah-wild-test
  (testing "ACAH wildcard with credentials flagged; without cred clean; enumerated clean"
    (is (= 1 (count (filter #(re-find #"(?i)Allow-Headers wildcard" (str (:title %))) (passive/check-cors {:url "https://h/"} {:status 200 :headers {"Access-Control-Allow-Headers" "*" "Access-Control-Allow-Credentials" "true"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)Allow-Headers wildcard" (str (:title %))) (passive/check-cors {:url "https://h/"} {:status 200 :headers {"Access-Control-Allow-Headers" "*"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)Allow-Headers wildcard" (str (:title %))) (passive/check-cors {:url "https://h/"} {:status 200 :headers {"Access-Control-Allow-Headers" "X-Token" "Access-Control-Allow-Credentials" "true"} :body ""})))))

(deftest check-sensitive-cred-url-test
  (testing "ftp/smtps URL with credentials flagged; bare host not flagged"
    (is (= 1 (count (filter #(re-find #"(?i)URL with embedded credentials" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "ftp://user:pass@files.example.com/x"}))))))
    (is (= 1 (count (filter #(re-find #"(?i)URL with embedded credentials" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "smtps://svc:secret@mail.example.com"}))))))
    (is (empty? (filter #(re-find #"(?i)URL with embedded credentials" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "ftp://files.example.com/x"}))))

(deftest check-apache-version-test
  (testing "Apache version in body flagged; generic text clean"
    (is (= 1 (count (filter #(re-find #"(?i)Apache version disclosure" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Apache/2.4.49 (Ubuntu)"}))))))
    (is (empty? (filter #(re-find #"(?i)Apache version disclosure" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the Apache web server"})))))

(deftest check-iis-version-test
  (testing "IIS version in body flagged; generic text clean"
    (is (= 1 (count (filter #(re-find #"(?i)IIS version disclosure" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Microsoft-IIS/8.5"}))))))
    (is (empty? (filter #(re-find #"(?i)IIS version disclosure" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the Microsoft IIS server"})))))

(deftest check-csp-wild-test
  (testing "wildcard default/script source flagged; specific origin clean"
    (is (= 1 (count (filter #(re-find #"(?i)wildcard default/script source" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Content-Security-Policy" "default-src *"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)wildcard default/script source" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Content-Security-Policy" "script-src https://cdn.example.com 'self'"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)wildcard default/script source" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Content-Security-Policy" "default-src 'self'; script-src 'self'"} :body ""})))))

(deftest check-nginx-version-test
  (testing "nginx version in body flagged; generic text clean"
    (is (= 1 (count (filter #(re-find #"(?i)nginx version disclosure" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "nginx/1.18.0 (Ubuntu)"}))))))
    (is (empty? (filter #(re-find #"(?i)nginx version disclosure" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the nginx web server"})))))

(deftest check-www-authenticate-test
  (testing "WWW-Authenticate over http flagged; https and no-header clean"
    (is (= 1 (count (filter #(re-find #"(?i)plaintext HTTP" (str (:title %))) (passive/check-www-authenticate {:url "http://h/login"} {:status 401 :headers {"WWW-Authenticate" "Basic realm=\"admin\""} :body ""}))))))
    (is (empty? (passive/check-www-authenticate {:url "https://h/login"} {:status 401 :headers {"WWW-Authenticate" "Basic realm=\"admin\""} :body ""}))))
    (is (empty? (passive/check-www-authenticate {:url "http://h/"} {:status 200 :headers {} :body ""})))

(deftest check-rp-unsafe-test
  (testing "unsafe-url flagged; standard tokens and absent clean"
    (is (= 1 (count (filter #(re-find #"(?i)unsafe-url" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Referrer-Policy" "unsafe-url"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)unsafe-url" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Referrer-Policy" "strict-origin"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)unsafe-url" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {} :body ""})))))

(deftest xss-smil-variant-test
  (testing "XSS SMIL animate payload present"
    (is (>= (count active/xss-payloads) 12))
    (is (some #(re-find #"(?i)onbegin" (str (:p %))) active/xss-payloads))))

(deftest xss-mathml-variant-test
  (testing "XSS MathML mtext payload present"
    (is (>= (count active/xss-payloads) 13))
    (is (some #(re-find #"(?i)<math" (str (:p %))) active/xss-payloads))))

(deftest sqli-unionall-variant-test
  (testing "SQLi UNION ALL payload present"
    (is (>= (count active/sqli-payloads) 13))
    (is (some #(re-find #"(?i)UNION ALL" (str (:p %))) active/sqli-payloads))))

(deftest trav-doubleenc-variant-test
  (testing "Traversal double-encoded payload present"
    (is (>= (count active/trav-payloads) 15))
    (is (some #(clojure.string/includes? (str (:p %)) "%252e%252e%252f") active/trav-payloads))))

(deftest crlf-hoax-variant-test
  (testing "CRLF hoax header payload present"
    (is (>= (count active/crlf-payloads) 12))
    (is (some #(re-find #"(?i)hoax=42" (str (:re %))) active/crlf-payloads))))

(deftest check-cors-acam-wild-test
  (testing "Allow-Methods * with credentials flagged; without clean"
    (is (= 1 (count (filter #(re-find #"(?i)Allow-Methods wildcard" (str (:title %))) (passive/check-cors {:url "https://h/" :headers {}} {:status 200 :headers {"Access-Control-Allow-Origin" "https://app.example.com" "Access-Control-Allow-Credentials" "true" "Access-Control-Allow-Methods" "*"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)Allow-Methods wildcard" (str (:title %))) (passive/check-cors {:url "https://h/" :headers {}} {:status 200 :headers {"Access-Control-Allow-Origin" "https://app.example.com" "Access-Control-Allow-Credentials" "true" "Access-Control-Allow-Methods" "GET, POST"} :body ""})))))

(deftest check-cache-pragma-only-test
  (testing "Set-Cookie with Pragma-only no-cache flagged; Cache-Control present clean"
    (is (= 1 (count (filter #(re-find #"(?i)Pragma-only" (str (:title %))) (passive/check-cache-privacy {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1" "Pragma" "no-cache"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)Pragma-only" (str (:title %))) (passive/check-cache-privacy {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1" "Pragma" "no-cache" "Cache-Control" "no-store"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)Pragma-only" (str (:title %))) (passive/check-cache-privacy {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "sid=1"} :body ""})))))

(deftest check-corp-unsafe-test
  (testing "CORP cross-origin flagged; same-origin and absent clean"
    (is (= 1 (count (filter #(re-find #"(?i)cross-origin permits" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Cross-Origin-Resource-Policy" "cross-origin"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)cross-origin permits" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"Cross-Origin-Resource-Policy" "same-origin"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)cross-origin permits" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {} :body ""})))))

(deftest xss-basetag-variant-test
  (testing "XSS base-tag payload present"
    (is (>= (count active/xss-payloads) 14))
    (is (some #(re-find #"(?i)<base" (str (:p %))) active/xss-payloads))))

(deftest ssti-family-test
  (testing "SSTI family present with marker payloads"
    (is (> (count active/rule-families) 5))
    (let [f (first (filter #(= "40021" (:rule-id %)) active/rule-families))]
      (is (= "CWE-94" (:cwe f)))
      (is (>= (count (:payloads f)) 4))
      (is (some #(re-find #"\{\{7\*7\}\}" (str (:p %))) (:payloads f))))))

(deftest check-server-version-test
  (testing "Server header with version flagged; plain Server and absent clean"
    (is (= 1 (count (filter #(re-find #"(?i)Server header exposes" (str (:title %))) (passive/check-server-version {:url "https://h/"} {:status 200 :headers {"Server" "nginx/1.18.0 (Ubuntu)"} :body ""}))))))
    (is (empty? (passive/check-server-version {:url "https://h/"} {:status 200 :headers {"Server" "nginx"} :body ""}))))
    (is (empty? (passive/check-server-version {:url "https://h/"} {:status 200 :headers {} :body ""})))

(deftest check-xxss-auditor-test
  (testing "X-XSS-Protection mode=allow flagged; 0 and absent clean"
    (is (= 1 (count (filter #(re-find #"(?i)XSS auditor" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-XSS-Protection" "1; mode=allow"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)XSS auditor" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-XSS-Protection" "0"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)XSS auditor" (str (:title %))) (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {} :body ""})))))

(deftest check-cookie-host-path-test
  (testing "__Host- without Path=/ flagged; with Path=/ clean"
    (is (= 1 (count (filter #(re-find #"(?i)__Host" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "__Host-sid=1; Secure; SameSite=Lax"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)__Host" (str (:title %))) (passive/check-cookie-flags {:url "https://h/"} {:status 200 :headers {"Set-Cookie" "__Host-sid=1; Secure; Path=/; SameSite=Lax"} :body ""})))))

(deftest check-powered-by-test
  (testing "X-Powered-By with version flagged; plain and absent clean"
    (is (= 1 (count (filter #(re-find #"(?i)X-Powered-By header exposes" (str (:title %))) (passive/check-server-version {:url "https://h/"} {:status 200 :headers {"X-Powered-By" "PHP/7.4.3"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)X-Powered-By header exposes" (str (:title %))) (passive/check-server-version {:url "https://h/"} {:status 200 :headers {"X-Powered-By" "PHP"} :body ""})))))

(deftest xxe-family-test
  (testing "XXE family present with payloads"
    (let [f (first (filter #(= "40020" (:rule-id %)) active/rule-families))]
      (is (= "CWE-611" (:cwe f)))
      (is (>= (count (:payloads f)) 3))
      (is (some #(re-find #"(?i)SYSTEM" (str (:p %))) (:payloads f))))))

(deftest ldap-family-test
  (testing "LDAP family present with payloads"
    (let [f (first (filter #(= "40022" (:rule-id %)) active/rule-families))]
      (is (= "CWE-90" (:cwe f)))
      (is (>= (count (:payloads f)) 3))
      (is (some #(re-find #"\*\)" (str (:p %))) (:payloads f))))))

(deftest nosqli-family-test
  (testing "NoSQL family present with operator payloads"
    (let [f (first (filter #(= "40023" (:rule-id %)) active/rule-families))]
      (is (= "CWE-943" (:cwe f)))
      (is (>= (count (:payloads f)) 3))
      (is (some #(re-find #"\$ne" (str (:p %))) (:payloads f))))))

(deftest el-family-test
  (testing "EL family present with payloads"
    (let [f (first (filter #(= "40024" (:rule-id %)) active/rule-families))]
      (is (= "CWE-917" (:cwe f)))
      (is (>= (count (:payloads f)) 3))
      (is (some #(re-find #"\$\{7\*7\}" (str (:p %))) (:payloads f))))))

(deftest check-caddy-version-test
  (testing "Caddy version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)caddy version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via caddy/2.7.4"})))))
    (is (empty? (filter #(re-find #"(?i)caddy version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the caddy web server"}))))))

(deftest check-litespeed-version-test
  (testing "LiteSpeed version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)litespeed version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Served by LiteSpeed/6.1.2"})))))
    (is (empty? (filter #(re-find #"(?i)litespeed version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the litespeed web server"}))))))

(deftest check-cors-null-test
  (testing "CORS null origin with credentials flagged; without credentials clean"
    (is (= 1 (count (filter #(re-find #"(?i)null origin" (str (:title %))) (passive/check-cors {:url "https://h/" :headers {}} {:status 200 :headers {"Access-Control-Allow-Origin" "null" "Access-Control-Allow-Credentials" "true"} :body ""}))))))
    (is (empty? (filter #(re-find #"(?i)null origin" (str (:title %))) (passive/check-cors {:url "https://h/" :headers {}} {:status 200 :headers {"Access-Control-Allow-Origin" "null"} :body ""})))))

(deftest check-tengine-version-test
  (testing "Tengine version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)tengine version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via tengine/2.3.2"})))))
    (is (empty? (filter #(re-find #"(?i)tengine version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the tengine web server"}))))))

(deftest check-openresty-version-test
  (testing "OpenResty version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)openresty version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via openresty/1.21.4"})))))
    (is (empty? (filter #(re-find #"(?i)openresty version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the openresty web server"}))))))

(deftest check-tomcat-version-test
  (testing "Apache Tomcat version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)apache tomcat version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Apache Tomcat/9.0.98"})))))
    (is (empty? (filter #(re-find #"(?i)apache tomcat version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the apache tomcat web server"}))))))

(deftest check-nodejs-version-test
  (testing "Node.js version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)node\.js version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Node.js/v20.11.1"})))))
    (is (empty? (filter #(re-find #"(?i)node\.js version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the node.js web server"}))))))

(deftest check-werkzeug-version-test
  (testing "Werkzeug version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)werkzeug version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Werkzeug/3.0.3"})))))
    (is (empty? (filter #(re-find #"(?i)werkzeug version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the werkzeug web server"}))))))

(deftest check-curl-version-test
  (testing "curl version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)curl version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via curl/8.5.0"})))))
    (is (empty? (filter #(re-find #"(?i)curl version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the curl tool"}))))))

(deftest check-wget-version-test
  (testing "wget version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)wget version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via wget/1.21.3"})))))
    (is (empty? (filter #(re-find #"(?i)wget version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the wget tool"}))))))

(deftest check-boa-version-test
  (testing "Boa version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)boa version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Boa/0.94.14"})))))
    (is (empty? (filter #(re-find #"(?i)boa version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the boa web server"}))))))

(deftest check-webmin-version-test
  (testing "Webmin version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)webmin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Webmin/1.941"})))))
    (is (empty? (filter #(re-find #"(?i)webmin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the webmin admin console"}))))))

(deftest check-varnish-version-test
  (testing "Varnish version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)varnish version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Varnish/7.5.0"})))))
    (is (empty? (filter #(re-find #"(?i)varnish version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the varnish cache server"}))))))

(deftest check-squid-version-test
  (testing "Squid version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)squid version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via squid/5.9"})))))
    (is (empty? (filter #(re-find #"(?i)squid version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the squid proxy server"}))))))

(deftest check-hikari-version-test
  (testing "Hikari version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)hikari version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Hikari/4.0.3"})))))
    (is (empty? (filter #(re-find #"(?i)hikari version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the hikari connection pool"}))))))

(deftest check-jetty-version-test
  (testing "Jetty version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)jetty version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Jetty/11.0.15"})))))
    (is (empty? (filter #(re-find #"(?i)jetty version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the jetty web server"}))))))

(deftest check-gretty-version-test
  (testing "Gretty version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)gretty version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Gretty/3.4.0"})))))
    (is (empty? (filter #(re-find #"(?i)gretty version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the gretty web server"}))))))

(deftest check-tcat-version-test
  (testing "Tcat version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)tcat version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Tcat/1.5.0"})))))
    (is (empty? (filter #(re-find #"(?i)tcat version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the tcat web server"}))))))

(deftest check-jboss-version-test
  (testing "JBoss version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)jboss version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via JBoss/7.4.0"})))))
    (is (empty? (filter #(re-find #"(?i)jboss version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the jboss application server"}))))))

(deftest check-weblogic-version-test
  (testing "WebLogic version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)weblogic version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via WebLogic/14.1.1"})))))
    (is (empty? (filter #(re-find #"(?i)weblogic version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the weblogic application server"}))))))

(deftest check-resin-version-test
  (testing "Resin version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)resin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Resin/4.0.51"})))))
    (is (empty? (filter #(re-find #"(?i)resin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the resin web server"}))))))

(deftest check-payara-version-test
  (testing "Payara version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)payara version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Payara/5.2021.10"})))))
    (is (empty? (filter #(re-find #"(?i)payara version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the payara application server"}))))))

(deftest check-wildfly-version-test
  (testing "WildFly version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)wildfly version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via WildFly/27.0.1"})))))
    (is (empty? (filter #(re-find #"(?i)wildfly version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the wildfly application server"}))))))

(deftest check-glassfish-version-test
  (testing "GlassFish version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)glassfish version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via GlassFish/5.1.0"})))))
    (is (empty? (filter #(re-find #"(?i)glassfish version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the glassfish application server"}))))))

(deftest check-grizzly-version-test
  (testing "Grizzly version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)grizzly version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Grizzly/4.1.0"})))))
    (is (empty? (filter #(re-find #"(?i)grizzly version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the grizzly web framework"}))))))

(deftest check-header-values-test
  (testing "X-Content-Type-Options / X-Frame-Options weak values flagged; clean values pass"
    (is (not (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-Content-Type-Options" "SNORF"} :body ""}))))
    (is (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-Content-Type-Options" "nosniff"} :body ""})))
    (is (not (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-Frame-Options" "ALLOW-FROM https://x/"} :body ""}))))
    (is (empty? (passive/check-header-variants {:url "https://h/"} {:status 200 :headers {"X-Frame-Options" "DENY"} :body ""})))))

(deftest check-mojolicious-version-test
  (testing "Mojolicious version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)mojolicious version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Mojolicious/9.39"})))))
    (is (empty? (filter #(re-find #"(?i)mojolicious version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the mojolicious web framework"}))))))

(deftest check-starlette-version-test
  (testing "Starlette version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)starlette version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Starlette/0.36.3"})))))
    (is (empty? (filter #(re-find #"(?i)starlette version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the starlette web framework"}))))))

(deftest check-tornado-version-test
  (testing "Tornado version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)tornado version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Tornado/6.4.0"})))))
    (is (empty? (filter #(re-find #"(?i)tornado version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the tornado web framework"}))))))

(deftest check-sanic-version-test
  (testing "Sanic version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)sanic version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Sanic/23.12.0"})))))
    (is (empty? (filter #(re-find #"(?i)sanic version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the sanic web framework"}))))))

(deftest check-quart-version-test
  (testing "Quart version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)quart version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Quart/0.19.4"})))))
    (is (empty? (filter #(re-find #"(?i)quart version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the quart web framework"}))))))

(deftest check-falcon-version-test
  (testing "Falcon version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)falcon version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Falcon/3.1.3"})))))
    (is (empty? (filter #(re-find #"(?i)falcon version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the falcon web framework"}))))))

(deftest check-elysia-version-test
  (testing "Elysia version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)elysia version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Elysia/1.2.0"})))))
    (is (empty? (filter #(re-find #"(?i)elysia version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the elysia web framework"}))))))

(deftest check-hono-version-test
  (testing "Hono version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)hono version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Hono/4.6.5"})))))
    (is (empty? (filter #(re-find #"(?i)hono version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the hono web framework"}))))))

(deftest check-fiber-version-test
  (testing "Fiber version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)fiber version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Fiber/2.52.5"})))))
    (is (empty? (filter #(re-find #"(?i)fiber version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the fiber web framework"}))))))

(deftest check-gin-version-test
  (testing "Gin version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)gin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Gin/1.9.1"})))))
    (is (empty? (filter #(re-find #"(?i)gin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the gin web framework"}))))))

(deftest check-echo-version-test
  (testing "Echo version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)echo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Echo/4.11.4"})))))
    (is (empty? (filter #(re-find #"(?i)echo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the echo web framework"}))))))

(deftest check-chi-version-test
  (testing "Chi version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)chi version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Chi/5.0.12"})))))
    (is (empty? (filter #(re-find #"(?i)chi version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the chi web router"}))))))

(deftest check-mux-version-test
  (testing "Mux version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)mux version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Mux/1.8.1"})))))
    (is (empty? (filter #(re-find #"(?i)mux version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the mux router"}))))))

(deftest check-gorilla-version-test
  (testing "Gorilla version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)gorilla version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Gorilla/1.8.0"})))))
    (is (empty? (filter #(re-find #"(?i)gorilla version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the gorilla web toolkit"}))))))

(deftest check-httprouter-version-test
  (testing "httprouter version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)httprouter version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via httprouter/1.3.0"})))))
    (is (empty? (filter #(re-find #"(?i)httprouter version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the httprouter router"}))))))

(deftest check-plack-version-test
  (testing "Plack version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)plack version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Plack/1.0051"})))))
    (is (empty? (filter #(re-find #"(?i)plack version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the plack web toolkit"}))))))

(deftest check-dancer-version-test
  (testing "Dancer version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)dancer version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Dancer/0.303"})))))
    (is (empty? (filter #(re-find #"(?i)dancer version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the dancer web framework"}))))))

(deftest check-catalyst-version-test
  (testing "Catalyst version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)catalyst version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Catalyst/5.90128"})))))
    (is (empty? (filter #(re-find #"(?i)catalyst version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the catalyst web framework"}))))))

(deftest check-starman-version-test
  (testing "Starman version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)starman version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Starman/0.4010"})))))
    (is (empty? (filter #(re-find #"(?i)starman version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the starman web server"}))))))

(deftest check-carton-version-test
  (testing "Carton version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)carton version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Carton/1.0.35"})))))
    (is (empty? (filter #(re-find #"(?i)carton version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the carton dependency manager"}))))))

(deftest check-lwp-version-test
  (testing "LWP version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)lwp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via LWP/6.68"})))))
    (is (empty? (filter #(re-find #"(?i)lwp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the lwp user agent"}))))))

(deftest check-dbix-version-test
  (testing "DBIx version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)dbix version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via DBIx/0.89"})))))
    (is (empty? (filter #(re-find #"(?i)dbix version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the dbix toolkit"}))))))

(deftest check-moose-version-test
  (testing "Moose version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)moose version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Moose/2.14"})))))
    (is (empty? (filter #(re-find #"(?i)moose version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the moose object system"}))))))

(deftest check-datetime-version-test
  (testing "DateTime version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)datetime version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via DateTime/1.66"})))))
    (is (empty? (filter #(re-find #"(?i)datetime version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the datetime module"}))))))

(deftest check-jsonpp-version-test
  (testing "JSON::PP version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)json::pp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via JSON::PP/4.16"})))))
    (is (empty? (filter #(re-find #"(?i)json::pp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the json::pp module"}))))))

(deftest check-encode-version-test
  (testing "Encode version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)encode version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Encode/3.19"})))))
    (is (empty? (filter #(re-find #"(?i)encode version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the encode module"}))))))

(deftest check-perl-version-test
  (testing "Perl version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)perl version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Perl/5.40.1"})))))
    (is (empty? (filter #(re-find #"(?i)perl version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the perl programming language"}))))))

(deftest check-digest-version-test
  (testing "Digest version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)digest version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Digest/1.20"})))))
    (is (empty? (filter #(re-find #"(?i)digest version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the digest module"}))))))

(deftest check-httptiny-version-test
  (testing "HTTP::Tiny version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)http::tiny version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via HTTP::Tiny/0.088"})))))
    (is (empty? (filter #(re-find #"(?i)http::tiny version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the http::tiny client"}))))))

(deftest check-carp-version-test
  (testing "Carp version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)carp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Carp/1.52"})))))
    (is (empty? (filter #(re-find #"(?i)carp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the carp module"}))))))

(deftest check-scalar-version-test
  (testing "Scalar version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)scalar version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Scalar/1.38"})))))
    (is (empty? (filter #(re-find #"(?i)scalar version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the scalar type"}))))))

(deftest check-list-version-test
  (testing "List version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)list version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via List/1.63"})))))
    (is (empty? (filter #(re-find #"(?i)list version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the list utility"}))))))

(deftest check-exporter-version-test
  (testing "Exporter version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)exporter version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Exporter/5.76"})))))
    (is (empty? (filter #(re-find #"(?i)exporter version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the exporter module"}))))))

(deftest check-getopt-version-test
  (testing "Getopt version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)getopt version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Getopt/2.33"})))))
    (is (empty? (filter #(re-find #"(?i)getopt version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the getopt module"}))))))

(deftest check-findbin-version-test
  (testing "FindBin version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)findbin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via FindBin/1.53"})))))
    (is (empty? (filter #(re-find #"(?i)findbin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the findbin module"}))))))

(deftest check-file-version-test
  (testing "File version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)file version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via File/5.45"})))))
    (is (empty? (filter #(re-find #"(?i)file version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the file module"}))))))

(deftest check-glob-version-test
  (testing "Glob version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)glob version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Glob/2.31"})))))
    (is (empty? (filter #(re-find #"(?i)glob version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the glob utility"}))))))

(deftest check-cwd-version-test
  (testing "Cwd version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)cwd version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Cwd/3.89"})))))
    (is (empty? (filter #(re-find #"(?i)cwd version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the cwd module"}))))))

(deftest check-extutils-version-test
  (testing "ExtUtils version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)extutils version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via ExtUtils/7.74"})))))
    (is (empty? (filter #(re-find #"(?i)extutils version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the extutils toolkit"}))))))

(deftest check-testharness-version-test
  (testing "Test-Harness version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)test-harness version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Test-Harness/3.50"})))))
    (is (empty? (filter #(re-find #"(?i)test-harness version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the test-harness module"}))))))

(deftest check-time-version-test
  (testing "Time version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)time version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Time/1.32"})))))
    (is (empty? (filter #(re-find #"(?i)time version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the time module"}))))))

(deftest check-pod-version-test
  (testing "Pod version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)pod version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Pod/4.22"})))))
    (is (empty? (filter #(re-find #"(?i)pod version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the pod module"}))))))

(deftest check-benchmark-version-test
  (testing "Benchmark version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)benchmark version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Benchmark/1.18"})))))
    (is (empty? (filter #(re-find #"(?i)benchmark version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the benchmark module"}))))))

(deftest check-b-version-test
  (testing "B version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)b version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via B/1.89"})))))
    (is (empty? (filter #(re-find #"(?i)b version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the b module"}))))))

(deftest check-develppport-version-test
  (testing "Devel-PPPort version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)devel-ppport version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Devel-PPPort/3.71"})))))
    (is (empty? (filter #(re-find #"(?i)devel-ppport version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the devel-ppport module"}))))))

(deftest check-math-version-test
  (testing "Math version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)math version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Math/0.12"})))))
    (is (empty? (filter #(re-find #"(?i)math version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the math library"}))))))

(deftest check-posix-version-test
  (testing "POSIX version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)posix version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via POSIX/1.38"})))))
    (is (empty? (filter #(re-find #"(?i)posix version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the posix standard"}))))))

(deftest check-socket-version-test
  (testing "Socket version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)socket version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Socket/2.036"})))))
    (is (empty? (filter #(re-find #"(?i)socket version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the socket module"}))))))

(deftest check-io-version-test
  (testing "IO version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)io version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via IO/0.21"})))))
    (is (empty? (filter #(re-find #"(?i)io version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the io module"}))))))

(deftest check-expect-version-test
  (testing "Expect version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)expect version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Expect/5.45"})))))
    (is (empty? (filter #(re-find #"(?i)expect version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the expect utility"}))))))

(deftest check-config-version-test
  (testing "Config version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)config version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Config/5.06"})))))
    (is (empty? (filter #(re-find #"(?i)config version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the config module"}))))))

(deftest check-locale-version-test
  (testing "Locale version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)locale version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Locale/5.01"})))))
    (is (empty? (filter #(re-find #"(?i)locale version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the locale module"}))))))

(deftest check-memoize-version-test
  (testing "Memoize version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)memoize version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Memoize/1.05"})))))
    (is (empty? (filter #(re-find #"(?i)memoize version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the memoize module"}))))))

(deftest check-bssolv-version-test
  (testing "BSSolv version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)bssolv version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via BSSolv/1.03"})))))
    (is (empty? (filter #(re-find #"(?i)bssolv version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the bssolv module"}))))))

(deftest check-bsversion-version-test
  (testing "BSVersion version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)bsversion version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via BSVersion/1.21"})))))
    (is (empty? (filter #(re-find #"(?i)bsversion version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the bsversion module"}))))))

(deftest check-class-version-test
  (testing "Class version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)class version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Class/1.75"})))))
    (is (empty? (filter #(re-find #"(?i)class version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the class system"}))))))

(deftest check-data-version-test
  (testing "Data version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)data version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Data/0.32"})))))
    (is (empty? (filter #(re-find #"(?i)data version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the data module"}))))))

(deftest check-diag-version-test
  (testing "Diag version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)diag version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Diag/5.07"})))))
    (is (empty? (filter #(re-find #"(?i)diag version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the diag module"}))))))

(deftest check-ebcdic-version-test
  (testing "EBCDIC version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)ebcdic version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via EBCDIC/2.14"})))))
    (is (empty? (filter #(re-find #"(?i)ebcdic version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the ebcdic encoding"}))))))

(deftest check-fence-version-test
  (testing "Fence version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)fence version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Fence/1.30"})))))
    (is (empty? (filter #(re-find #"(?i)fence version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the fence module"}))))))

(deftest check-getopt2-version-test
  (testing "Getopt2 version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)getopt2 version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Getopt2/2.33"})))))
    (is (empty? (filter #(re-find #"(?i)getopt2 version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the getopt2 module"}))))))

(deftest check-hash-version-test
  (testing "Hash version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)hash version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Hash/1.38"})))))
    (is (empty? (filter #(re-find #"(?i)hash version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the hash module"}))))))

(deftest check-host-version-test
  (testing "Host version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)host version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Host/6.21"})))))
    (is (empty? (filter #(re-find #"(?i)host version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the host module"}))))))

(deftest check-ioasync-version-test
  (testing "IO-Async version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)io-async version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via IO-Async/0.04"})))))
    (is (empty? (filter #(re-find #"(?i)io-async version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the io-async module"}))))))

(deftest check-ioselect-version-test
  (testing "IO-Select version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)io-select version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via IO-Select/1.58"})))))
    (is (empty? (filter #(re-find #"(?i)io-select version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the io-select module"}))))))

(deftest check-mime-version-test
  (testing "MIME version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)mime version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via MIME/3.27"})))))
    (is (empty? (filter #(re-find #"(?i)mime version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the mime type"}))))))

(deftest check-msgpack-version-test
  (testing "MsgPack version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)msgpack version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via MsgPack/1.09"})))))
    (is (empty? (filter #(re-find #"(?i)msgpack version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the msgpack format"}))))))

(deftest check-op-version-test
  (testing "Op version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)op version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Op/0.35"})))))
    (is (empty? (filter #(re-find #"(?i)op version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the op module"}))))))

(deftest check-oo-version-test
  (testing "OO version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)oo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via OO/0.17"})))))
    (is (empty? (filter #(re-find #"(?i)oo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the oo module"}))))))

(deftest check-oodim-version-test
  (testing "OODim version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)oodim version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via OODim/1.03"})))))
    (is (empty? (filter #(re-find #"(?i)oodim version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the oodim module"}))))))

(deftest check-opi-version-test
  (testing "OPI version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)opi version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via OPI/2.14"})))))
    (is (empty? (filter #(re-find #"(?i)opi version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the opi module"}))))))

(deftest check-os-version-test
  (testing "OS version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)os version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via OS/3.45"})))))
    (is (empty? (filter #(re-find #"(?i)os version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the os module"}))))))

(deftest check-perlio-version-test
  (testing "PerlIO version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)perlio version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via PerlIO/1.10"})))))
    (is (empty? (filter #(re-find #"(?i)perlio version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the perlio layer"}))))))

(deftest check-pokemon-version-test
  (testing "Pokemon version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)pokemon version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Pokemon/2.20"})))))
    (is (empty? (filter #(re-find #"(?i)pokemon version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the pokemon module"}))))))

(deftest check-lighttpd-version-test
  (testing "lighttpd version flagged; plain mention clean"
    (is (= 1 (count (filter #(re-find #"(?i)lighttpd version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via lighttpd/1.4.74"})))))
    (is (empty? (filter #(re-find #"(?i)lighttpd version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the lighttpd web server"}))))))

(deftest check-version-batch-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)haproxy version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via HAProxy/2.8"})))))
    (is (empty? (filter #(re-find #"(?i)haproxy version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the haproxy config"}))))
    (is (= 1 (count (filter #(re-find #"(?i)traefik version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Traefik/3.1"})))))
    (is (empty? (filter #(re-find #"(?i)traefik version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the traefik dashboard"}))))
    (is (= 1 (count (filter #(re-find #"(?i)envoy version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Envoy/1.31"})))))
    (is (empty? (filter #(re-find #"(?i)envoy version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the envoy config"}))))
    (is (= 1 (count (filter #(re-find #"(?i)cherokee version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Cherokee/1.2"})))))
    (is (empty? (filter #(re-find #"(?i)cherokee version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the cherokee web server"}))))
    (is (= 1 (count (filter #(re-find #"(?i)proxygen version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Proxygen/10.4"})))))
    (is (empty? (filter #(re-find #"(?i)proxygen version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the proxygen library"}))))
    (is (= 1 (count (filter #(re-find #"(?i)istio version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Istio/1.24"})))))
    (is (empty? (filter #(re-find #"(?i)istio version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "istioctl analyze"}))))
    (is (= 1 (count (filter #(re-find #"(?i)gunicorn version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Gunicorn/22.0"})))))
    (is (empty? (filter #(re-find #"(?i)gunicorn version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the gunicorn config"}))))
    (is (= 1 (count (filter #(re-find #"(?i)unicorn version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Unicorn/6.1"})))))
    (is (empty? (filter #(re-find #"(?i)unicorn version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "unicorn the symbol"}))))
    (is (= 1 (count (filter #(re-find #"(?i)puma version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Puma/6.4"})))))
    (is (empty? (filter #(re-find #"(?i)puma version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "puma the animal in the doc"}))))
    (is (= 1 (count (filter #(re-find #"(?i)passenger version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Passenger/6.0"})))))
    (is (empty? (filter #(re-find #"(?i)passenger version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "passenger list"}))))))

(deftest open-gap-families-test
  (testing "open-gap 10 families: new families + variant counts"
    (is (>= (count active/sqli-payloads) 13))
    (is (>= (count active/xss-payloads) 14))
    (is (>= (count active/cmdi-payloads) 11))
    (is (>= (count active/trav-payloads) 15))
    (is (>= (count active/crlf-payloads) 12))
    (is (>= (count active/ssrf-payloads) 3))
    (is (>= (count active/rfi-payloads) 3))
    (is (>= (count active/deser-payloads) 3))
    (is (some #(= "40025" (:rule-id %)) active/rule-families))
    (is (some #(= "40026" (:rule-id %)) active/rule-families))
    (is (some #(= "40027" (:rule-id %)) active/rule-families))
    (is (= "CWE-918" (:cwe (first (filter #(= "40025" (:rule-id %)) active/rule-families)))))
    (is (= "CWE-502" (:cwe (first (filter #(= "40027" (:rule-id %)) active/rule-families)))))
    (is (>= (count active/rule-families) 13))))

(deftest nvd-import-catalog-test
  (testing "cwe-cve catalog covers all rule CWEs (imported, not invented)"
    (let [filesystem (fs-host/host-filesystem
                       {:root (.realpathSync (js/require "fs") ".")})
          catalog (edn/read-string (fs/read filesystem "resources/zap_proxy/catalog/cwe-cve.edn"))
          entries (:entries catalog)
          rule-cwes (set (map #(get % :zap-proxy.rule/cwe) (edn/read-string (fs/read filesystem "resources/zap_proxy/rules/rules.edn"))))]
      (is (every? #(contains? entries %) rule-cwes))
      (is (contains? entries "CWE-918"))
      (is (contains? entries "CWE-502"))
      (is (pos? (count (:cve-ids (get entries "CWE-918")))))
      (is (pos? (count (:cve-ids (get entries "CWE-502")))))
      (is (every? #(re-matches #"CVE-\d{4}-\d+" %) (mapcat :cve-ids (vals entries)))))))

(deftest check-version-batch2-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)express version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Express/4.19"})))))
    (is (empty? (filter #(re-find #"(?i)express version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the express route"}))))
    (is (= 1 (count (filter #(re-find #"(?i)fastify version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Fastify/5.2"})))))
    (is (empty? (filter #(re-find #"(?i)fastify version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the fastify plugin"}))))
    (is (= 1 (count (filter #(re-find #"(?i)koa version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Koa/2.16"})))))
    (is (empty? (filter #(re-find #"(?i)koa version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the koa middleware"}))))
    (is (= 1 (count (filter #(re-find #"(?i)flask version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Flask/3.1"})))))
    (is (empty? (filter #(re-find #"(?i)flask version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the flask app factory"}))))
    (is (= 1 (count (filter #(re-find #"(?i)django version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Django/5.1"})))))
    (is (empty? (filter #(re-find #"(?i)django version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the django settings"}))))
    (is (= 1 (count (filter #(re-find #"(?i)rails version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Rails/7.2"})))))
    (is (empty? (filter #(re-find #"(?i)rails version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the rails guide"}))))
    (is (= 1 (count (filter #(re-find #"(?i)laravel version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Laravel/11.30"})))))
    (is (empty? (filter #(re-find #"(?i)laravel version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the laravel docs"}))))
    (is (= 1 (count (filter #(re-find #"(?i)symfony version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Symfony/7.2"})))))
    (is (empty? (filter #(re-find #"(?i)symfony version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the symfony console"}))))
    (is (= 1 (count (filter #(re-find #"(?i)spring version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Spring/6.2"})))))
    (is (empty? (filter #(re-find #"(?i)spring version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "spring boot app"}))))
    (is (= 1 (count (filter #(re-find #"(?i)aspnet version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via ASP.NET/9.0"})))))
    (is (empty? (filter #(re-find #"(?i)aspnet version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the aspnet core docs"}))))))

(deftest check-version-batch3-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)wordpress version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via WordPress/6.7"})))))
    (is (empty? (filter #(re-find #"(?i)wordpress version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the wordpress theme"}))))
    (is (= 1 (count (filter #(re-find #"(?i)drupal version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Drupal/11.1"})))))
    (is (empty? (filter #(re-find #"(?i)drupal version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the drupal module"}))))
    (is (= 1 (count (filter #(re-find #"(?i)joomla version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Joomla/5.2"})))))
    (is (empty? (filter #(re-find #"(?i)joomla version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the joomla admin"}))))
    (is (= 1 (count (filter #(re-find #"(?i)nextjs version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via NextJS/15.1"})))))
    (is (empty? (filter #(re-find #"(?i)nextjs version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the nextjs app dir"}))))
    (is (= 1 (count (filter #(re-find #"(?i)nuxt version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Nuxt/3.15"})))))
    (is (empty? (filter #(re-find #"(?i)nuxt version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the nuxt component"}))))
    (is (= 1 (count (filter #(re-find #"(?i)hapi version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Hapi/21.4"})))))
    (is (empty? (filter #(re-find #"(?i)hapi version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the hapi route"}))))
    (is (= 1 (count (filter #(re-find #"(?i)adonis version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Adonis/6.1"})))))
    (is (empty? (filter #(re-find #"(?i)adonis version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the adonis template"}))))
    (is (= 1 (count (filter #(re-find #"(?i)cakephp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via CakePHP/5.1"})))))
    (is (empty? (filter #(re-find #"(?i)cakephp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the cakephp bake"}))))
    (is (= 1 (count (filter #(re-find #"(?i)codeigniter version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via CodeIgniter/4.6"})))))
    (is (empty? (filter #(re-find #"(?i)codeigniter version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the codeigniter controller"}))))
    (is (= 1 (count (filter #(re-find #"(?i)slim version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Slim/4.12"})))))
    (is (empty? (filter #(re-find #"(?i)slim version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the slim router"}))))))

(deftest check-version-batch4-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)magento version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Magento/2.4"})))))
    (is (empty? (filter #(re-find #"(?i)magento version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the magento admin"}))))
    (is (= 1 (count (filter #(re-find #"(?i)prestashop version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via PrestaShop/8.1"})))))
    (is (empty? (filter #(re-find #"(?i)prestashop version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the prestashop theme"}))))
    (is (= 1 (count (filter #(re-find #"(?i)opencart version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via OpenCart/4.0"})))))
    (is (empty? (filter #(re-find #"(?i)opencart version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the opencart extension"}))))
    (is (= 1 (count (filter #(re-find #"(?i)saleor version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Saleor/3.20"})))))
    (is (empty? (filter #(re-find #"(?i)saleor version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the saleor dashboard"}))))
    (is (= 1 (count (filter #(re-find #"(?i)medusa version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Medusa/2.0"})))))
    (is (empty? (filter #(re-find #"(?i)medusa version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the medusa plugin"}))))
    (is (= 1 (count (filter #(re-find #"(?i)strapi version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Strapi/5.8"})))))
    (is (empty? (filter #(re-find #"(?i)strapi version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the strapi content type"}))))
    (is (= 1 (count (filter #(re-find #"(?i)ghost version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Ghost/5.9"})))))
    (is (empty? (filter #(re-find #"(?i)ghost version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the ghost theme"}))))
    (is (= 1 (count (filter #(re-find #"(?i)keystone version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Keystone/6.2"})))))
    (is (empty? (filter #(re-find #"(?i)keystone version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the keystone list"}))))
    (is (= 1 (count (filter #(re-find #"(?i)payload version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Payload/3.2"})))))
    (is (empty? (filter #(re-find #"(?i)payload version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the payload collection"}))))
    (is (= 1 (count (filter #(re-find #"(?i)sanity version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Sanity/3.5"})))))
    (is (empty? (filter #(re-find #"(?i)sanity version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the sanity schema"}))))))

(deftest check-version-batch5-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)redis version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Redis/7.2"})))))
    (is (empty? (filter #(re-find #"(?i)redis version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the redis cache"}))))
    (is (= 1 (count (filter #(re-find #"(?i)postgres version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Postgres/16.1"})))))
    (is (empty? (filter #(re-find #"(?i)postgres version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the postgres database"}))))
    (is (= 1 (count (filter #(re-find #"(?i)mysql version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via MySQL/8.0"})))))
    (is (empty? (filter #(re-find #"(?i)mysql version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the mysql server"}))))
    (is (= 1 (count (filter #(re-find #"(?i)mongodb version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via MongoDB/7.0"})))))
    (is (empty? (filter #(re-find #"(?i)mongodb version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the mongodb atlas docs"}))))
    (is (= 1 (count (filter #(re-find #"(?i)mariadb version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via MariaDB/11.4"})))))
    (is (empty? (filter #(re-find #"(?i)mariadb version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the mariadb docker image"}))))
    (is (= 1 (count (filter #(re-find #"(?i)elasticsearch version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Elasticsearch/8.12"})))))
    (is (empty? (filter #(re-find #"(?i)elasticsearch version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the elasticsearch index"}))))
    (is (= 1 (count (filter #(re-find #"(?i)solr version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Solr/9.5"})))))
    (is (empty? (filter #(re-find #"(?i)solr version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the solr collection"}))))
    (is (= 1 (count (filter #(re-find #"(?i)typesense version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Typesense/26.0"})))))
    (is (empty? (filter #(re-find #"(?i)typesense version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the typesense collection"}))))
    (is (= 1 (count (filter #(re-find #"(?i)meilisearch version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Meilisearch/1.10"})))))
    (is (empty? (filter #(re-find #"(?i)meilisearch version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the meilisearch index"}))))
    (is (= 1 (count (filter #(re-find #"(?i)sphinx version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Sphinx/7.2"})))))
    (is (empty? (filter #(re-find #"(?i)sphinx version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the sphinx docs"}))))))

(deftest check-version-batch6-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)docker version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Docker/27.3"})))))
    (is (empty? (filter #(re-find #"(?i)docker version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the docker image"}))))
    (is (= 1 (count (filter #(re-find #"(?i)kubernetes version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Kubernetes/1.31"})))))
    (is (empty? (filter #(re-find #"(?i)kubernetes version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the kubernetes cluster"}))))
    (is (= 1 (count (filter #(re-find #"(?i)prometheus version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Prometheus/2.55"})))))
    (is (empty? (filter #(re-find #"(?i)prometheus version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the prometheus scrape"}))))
    (is (= 1 (count (filter #(re-find #"(?i)grafana version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Grafana/11.3"})))))
    (is (empty? (filter #(re-find #"(?i)grafana version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the grafana dashboard"}))))
    (is (= 1 (count (filter #(re-find #"(?i)jenkins version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Jenkins/2.462"})))))
    (is (empty? (filter #(re-find #"(?i)jenkins version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the jenkins pipeline"}))))
    (is (= 1 (count (filter #(re-find #"(?i)gitlab version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via GitLab/17.6"})))))
    (is (empty? (filter #(re-find #"(?i)gitlab version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the gitlab runner"}))))
    (is (= 1 (count (filter #(re-find #"(?i)github version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via GitHub/3.9"})))))
    (is (empty? (filter #(re-find #"(?i)github version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the github action"}))))
    (is (= 1 (count (filter #(re-find #"(?i)node version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Node/22.12"})))))
    (is (empty? (filter #(re-find #"(?i)node version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the node modules"}))))
    (is (= 1 (count (filter #(re-find #"(?i)deno version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Deno/2.0"})))))
    (is (empty? (filter #(re-find #"(?i)deno version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the deno Deploy docs"}))))
    (is (= 1 (count (filter #(re-find #"(?i)bun version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Bun/1.1"})))))
    (is (empty? (filter #(re-find #"(?i)bun version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the bun install"}))))))

(deftest check-version-batch7-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)php version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via PHP/8.3"})))))
    (is (empty? (filter #(re-find #"(?i)php version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the phpinfo page"}))))
    (is (= 1 (count (filter #(re-find #"(?i)python version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Python/3.12"})))))
    (is (empty? (filter #(re-find #"(?i)python version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the python path"}))))
    (is (= 1 (count (filter #(re-find #"(?i)ruby version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Ruby/3.3"})))))
    (is (empty? (filter #(re-find #"(?i)ruby version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the ruby gem"}))))
    (is (= 1 (count (filter #(re-find #"(?i)go version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Go/1.22"})))))
    (is (empty? (filter #(re-find #"(?i)go version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "go to the next page"}))))
    (is (= 1 (count (filter #(re-find #"(?i)java version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Java/21.0"})))))
    (is (empty? (filter #(re-find #"(?i)java version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the java package"}))))
    (is (= 1 (count (filter #(re-find #"(?i)rust version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Rust/1.82"})))))
    (is (empty? (filter #(re-find #"(?i)rust version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the rust crate"}))))
    (is (= 1 (count (filter #(re-find #"(?i)clojure version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Clojure/1.11"})))))
    (is (empty? (filter #(re-find #"(?i)clojure version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the clojure REPL"}))))
    (is (= 1 (count (filter #(re-find #"(?i)scala version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Scala/3.4"})))))
    (is (empty? (filter #(re-find #"(?i)scala version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the scala compiler"}))))
    (is (= 1 (count (filter #(re-find #"(?i)dotnet version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Dotnet/8.0"})))))
    (is (empty? (filter #(re-find #"(?i)dotnet version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the dotnet SDK"}))))
    (is (= 1 (count (filter #(re-find #"(?i)erlang version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Erlang/26.2"})))))
    (is (empty? (filter #(re-find #"(?i)erlang version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the erlang node"}))))))

(deftest check-version-batch8-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)play version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Play/3.0"})))))
    (is (empty? (filter #(re-find #"(?i)play version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the play framework"}))))
    (is (= 1 (count (filter #(re-find #"(?i)akka version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Akka/2.9"})))))
    (is (empty? (filter #(re-find #"(?i)akka version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the akka actor"}))))
    (is (= 1 (count (filter #(re-find #"(?i)quarkus version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Quarkus/3.7"})))))
    (is (empty? (filter #(re-find #"(?i)quarkus version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the quarkus extension"}))))
    (is (= 1 (count (filter #(re-find #"(?i)micronaut version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Micronaut/4.2"})))))
    (is (empty? (filter #(re-find #"(?i)micronaut version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the micronaut docs"}))))
    (is (= 1 (count (filter #(re-find #"(?i)vertx version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Vertx/4.5"})))))
    (is (empty? (filter #(re-find #"(?i)vertx version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the vertx verticle"}))))
    (is (= 1 (count (filter #(re-find #"(?i)dropwizard version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Dropwizard/4.0"})))))
    (is (empty? (filter #(re-find #"(?i)dropwizard version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the dropwizard config"}))))
    (is (= 1 (count (filter #(re-find #"(?i)jooby version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Jooby/3.5"})))))
    (is (empty? (filter #(re-find #"(?i)jooby version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the jooby module"}))))
    (is (= 1 (count (filter #(re-find #"(?i)helidon version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Helidon/4.1"})))))
    (is (empty? (filter #(re-find #"(?i)helidon version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the helidon webserver"}))))
    (is (= 1 (count (filter #(re-find #"(?i)openliberty version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via OpenLiberty/24.0"})))))
    (is (empty? (filter #(re-find #"(?i)openliberty version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the openliberty server"}))))
    (is (= 1 (count (filter #(re-find #"(?i)kotlin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Kotlin/1.9"})))))
    (is (empty? (filter #(re-find #"(?i)kotlin version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the kotlin DSL"}))))))

(deftest check-version-batch9-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)feathers version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Feathers/5.0"})))))
    (is (empty? (filter #(re-find #"(?i)feathers version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the feathers service"}))))
    (is (= 1 (count (filter #(re-find #"(?i)loopback version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via LoopBack/4.0"})))))
    (is (empty? (filter #(re-find #"(?i)loopback version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the loopback model"}))))
    (is (= 1 (count (filter #(re-find #"(?i)meteor version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Meteor/2.16"})))))
    (is (empty? (filter #(re-find #"(?i)meteor version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the meteor collection"}))))
    (is (= 1 (count (filter #(re-find #"(?i)blitz version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Blitz/2.2"})))))
    (is (empty? (filter #(re-find #"(?i)blitz version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the blitz query"}))))
    (is (= 1 (count (filter #(re-find #"(?i)redwood version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Redwood/6.5"})))))
    (is (empty? (filter #(re-find #"(?i)redwood version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the redwood cell"}))))
    (is (= 1 (count (filter #(re-find #"(?i)wasp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Wasp/0.16"})))))
    (is (empty? (filter #(re-find #"(?i)wasp version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the wasp app"}))))
    (is (= 1 (count (filter #(re-find #"(?i)expo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Expo/52.0"})))))
    (is (empty? (filter #(re-find #"(?i)expo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the expo routing"}))))
    (is (= 1 (count (filter #(re-find #"(?i)ionic version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Ionic/8.0"})))))
    (is (empty? (filter #(re-find #"(?i)ionic version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the ionic modal"}))))
    (is (= 1 (count (filter #(re-find #"(?i)cordova version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Cordova/13.0"})))))
    (is (empty? (filter #(re-find #"(?i)cordova version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the cordova plugin"}))))
    (is (= 1 (count (filter #(re-find #"(?i)electron version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Electron/33.0"})))))
    (is (empty? (filter #(re-find #"(?i)electron version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the electron app"}))))))

(deftest check-version-batch10-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)angular version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Angular/19.0"})))))
    (is (empty? (filter #(re-find #"(?i)angular version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the angular component"}))))
    (is (= 1 (count (filter #(re-find #"(?i)react version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via React/19.0"})))))
    (is (empty? (filter #(re-find #"(?i)react version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the react hook"}))))
    (is (= 1 (count (filter #(re-find #"(?i)vue version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Vue/3.5"})))))
    (is (empty? (filter #(re-find #"(?i)vue version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the vue router"}))))
    (is (= 1 (count (filter #(re-find #"(?i)svelte version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Svelte/5.10"})))))
    (is (empty? (filter #(re-find #"(?i)svelte version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the svelte store"}))))
    (is (= 1 (count (filter #(re-find #"(?i)backbone version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Backbone/1.6"})))))
    (is (empty? (filter #(re-find #"(?i)backbone version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the backbone view"}))))
    (is (= 1 (count (filter #(re-find #"(?i)ember version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Ember/5.12"})))))
    (is (empty? (filter #(re-find #"(?i)ember version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the ember route"}))))
    (is (= 1 (count (filter #(re-find #"(?i)knockout version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Knockout/3.5"})))))
    (is (empty? (filter #(re-find #"(?i)knockout version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the knockout binding"}))))
    (is (= 1 (count (filter #(re-find #"(?i)dojo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Dojo/1.17"})))))
    (is (empty? (filter #(re-find #"(?i)dojo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the dojo widget"}))))
    (is (= 1 (count (filter #(re-find #"(?i)preact version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Preact/10.22"})))))
    (is (empty? (filter #(re-find #"(?i)preact version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the preact component"}))))
    (is (= 1 (count (filter #(re-find #"(?i)solid version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Solid/1.9"})))))
    (is (empty? (filter #(re-find #"(?i)solid version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the solid signal"}))))))

(deftest check-version-batch11-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)nextcloud version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Nextcloud/29.0"})))))
    (is (empty? (filter #(re-find #"(?i)nextcloud version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the nextcloud app"}))))
    (is (= 1 (count (filter #(re-find #"(?i)owncloud version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via ownCloud/10.13"})))))
    (is (empty? (filter #(re-find #"(?i)owncloud version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the owncloud share"}))))
    (is (= 1 (count (filter #(re-find #"(?i)opensearch version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via OpenSearch/2.13"})))))
    (is (empty? (filter #(re-find #"(?i)opensearch version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the opensearch index"}))))
    (is (= 1 (count (filter #(re-find #"(?i)logstash version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Logstash/8.15"})))))
    (is (empty? (filter #(re-find #"(?i)logstash version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the logstash pipeline"}))))
    (is (= 1 (count (filter #(re-find #"(?i)kibana version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Kibana/8.15"})))))
    (is (empty? (filter #(re-find #"(?i)kibana version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the kibana dashboard"}))))
    (is (= 1 (count (filter #(re-find #"(?i)filebeat version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Filebeat/8.15"})))))
    (is (empty? (filter #(re-find #"(?i)filebeat version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the filebeat input"}))))
    (is (= 1 (count (filter #(re-find #"(?i)fluentd version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Fluentd/1.17"})))))
    (is (empty? (filter #(re-find #"(?i)fluentd version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the fluentd buffer"}))))
    (is (= 1 (count (filter #(re-find #"(?i)consul version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Consul/1.19"})))))
    (is (empty? (filter #(re-find #"(?i)consul version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the consul agent"}))))
    (is (= 1 (count (filter #(re-find #"(?i)vault version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Vault/1.17"})))))
    (is (empty? (filter #(re-find #"(?i)vault version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the vault policy"}))))
    (is (= 1 (count (filter #(re-find #"(?i)etcd version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via etcd/3.5"})))))
    (is (empty? (filter #(re-find #"(?i)etcd version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the etcd keyspace"}))))))

(deftest check-version-batch12-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)shopify version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Shopify/2.0"})))))
    (is (empty? (filter #(re-find #"(?i)shopify version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the shopify store"}))))
    (is (= 1 (count (filter #(re-find #"(?i)wix version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Wix/3.0"})))))
    (is (empty? (filter #(re-find #"(?i)wix version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the wix site"}))))
    (is (= 1 (count (filter #(re-find #"(?i)squarespace version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Squarespace/7.1"})))))
    (is (empty? (filter #(re-find #"(?i)squarespace version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the squarespace template"}))))
    (is (= 1 (count (filter #(re-find #"(?i)webflow version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Webflow/4.0"})))))
    (is (empty? (filter #(re-find #"(?i)webflow version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the webflow CMS"}))))
    (is (= 1 (count (filter #(re-find #"(?i)framer version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Framer/2.1"})))))
    (is (empty? (filter #(re-find #"(?i)framer version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the framer canvas"}))))
    (is (= 1 (count (filter #(re-find #"(?i)shopware version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Shopware/6.6"})))))
    (is (empty? (filter #(re-find #"(?i)shopware version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the shopware shop"}))))
    (is (= 1 (count (filter #(re-find #"(?i)commercetools version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Commercetools/3.0"})))))
    (is (empty? (filter #(re-find #"(?i)commercetools version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the commercetools project"}))))
    (is (= 1 (count (filter #(re-find #"(?i)spryker version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Spryker/2.5"})))))
    (is (empty? (filter #(re-find #"(?i)spryker version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the spryker storefront"}))))
    (is (= 1 (count (filter #(re-find #"(?i)sulu version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Sulu/2.6"})))))
    (is (empty? (filter #(re-find #"(?i)sulu version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the sulu admin"}))))
    (is (= 1 (count (filter #(re-find #"(?i)api-platform version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via API-Platform/3.3"})))))
    (is (empty? (filter #(re-find #"(?i)api-platform version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the api-platform docs"}))))))

(deftest check-version-batch13-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)matomo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Matomo/5.1"})))))
    (is (empty? (filter #(re-find #"(?i)matomo version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the matomo tracker"}))))
    (is (= 1 (count (filter #(re-find #"(?i)plausible version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Plausible/5.0"})))))
    (is (empty? (filter #(re-find #"(?i)plausible version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the plausible script"}))))
    (is (= 1 (count (filter #(re-find #"(?i)umami version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Umami/2.8"})))))
    (is (empty? (filter #(re-find #"(?i)umami version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the umami dashboard"}))))
    (is (= 1 (count (filter #(re-find #"(?i)posthog version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via PostHog/1.140"})))))
    (is (empty? (filter #(re-find #"(?i)posthog version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the posthog snippet"}))))
    (is (= 1 (count (filter #(re-find #"(?i)mixpanel version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Mixpanel/2.50"})))))
    (is (empty? (filter #(re-find #"(?i)mixpanel version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the mixpanel SDK"}))))
    (is (= 1 (count (filter #(re-find #"(?i)amplitude version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Amplitude/1.0"})))))
    (is (empty? (filter #(re-find #"(?i)amplitude version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the amplitude events"}))))
    (is (= 1 (count (filter #(re-find #"(?i)hotjar version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Hotjar/3.0"})))))
    (is (empty? (filter #(re-find #"(?i)hotjar version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the hotjar heatmap"}))))
    (is (= 1 (count (filter #(re-find #"(?i)fullstory version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via FullStory/1.50"})))))
    (is (empty? (filter #(re-find #"(?i)fullstory version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the fullstory session"}))))
    (is (= 1 (count (filter #(re-find #"(?i)logrocket version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via LogRocket/7.0"})))))
    (is (empty? (filter #(re-find #"(?i)logrocket version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the logrocket player"}))))
    (is (= 1 (count (filter #(re-find #"(?i)sentry version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Sentry/24.11"})))))
    (is (empty? (filter #(re-find #"(?i)sentry version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the sentry DSN"}))))))

(deftest check-version-batch14-10-test
  (testing "10 batched version patterns flagged; plain mentions clean"
    (is (= 1 (count (filter #(re-find #"(?i)cloudflare version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Cloudflare/1.0"})))))
    (is (empty? (filter #(re-find #"(?i)cloudflare version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the cloudflare ray"}))))
    (is (= 1 (count (filter #(re-find #"(?i)akamai version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Akamai/2.0"})))))
    (is (empty? (filter #(re-find #"(?i)akamai version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the akamai edge"}))))
    (is (= 1 (count (filter #(re-find #"(?i)fastly version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Fastly/3.0"})))))
    (is (empty? (filter #(re-find #"(?i)fastly version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the fastly POP"}))))
    (is (= 1 (count (filter #(re-find #"(?i)cloudfront version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via CloudFront/4.0"})))))
    (is (empty? (filter #(re-find #"(?i)cloudfront version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the cloudfront distribution"}))))
    (is (= 1 (count (filter #(re-find #"(?i)incapsula version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Incapsula/2.5"})))))
    (is (empty? (filter #(re-find #"(?i)incapsula version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the incapsula cookie"}))))
    (is (= 1 (count (filter #(re-find #"(?i)sucuri version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Sucuri/1.2"})))))
    (is (empty? (filter #(re-find #"(?i)sucuri version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the sucuri block page"}))))
    (is (= 1 (count (filter #(re-find #"(?i)wordfence version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Wordfence/7.11"})))))
    (is (empty? (filter #(re-find #"(?i)wordfence version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the wordfence firewall"}))))
    (is (= 1 (count (filter #(re-find #"(?i)imperva version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Imperva/3.0"})))))
    (is (empty? (filter #(re-find #"(?i)imperva version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the imperva policy"}))))
    (is (= 1 (count (filter #(re-find #"(?i)vercel version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Vercel/2.0"})))))
    (is (empty? (filter #(re-find #"(?i)vercel version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the vercel deployment"}))))
    (is (= 1 (count (filter #(re-find #"(?i)netlify version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "Serving via Netlify/3.6"})))))
    (is (empty? (filter #(re-find #"(?i)netlify version" (str (:title %))) (passive/check-sensitive-info {:url "https://h/"} {:status 200 :headers {} :body "the netlify edge function"}))))))

(deftest blind-differential-test
  (testing "boolean differential skeleton for blind SQLi (no requests sent)"
    (is (true? (active/boolean-differential? {:status 200 :body "hello world"} {:status 500 :body "error"})))
    (is (true? (active/boolean-differential? {:status 200 :body "aaaaaaaaaaaaaaaa"} {:status 200 :body "a"})))
    (is (false? (active/boolean-differential? {:status 200 :body "same"} {:status 200 :body "same"})))
    (is (false? (active/boolean-differential? nil {:status 200 :body "x"})))
    (is (false? (active/boolean-differential? {:status 200 :body "x"} nil)))
    (let [sig (active/response-signature {:status 200 :body "hello world"})]
      (is (= 200 (:status sig)))
      (is (= 11 (:length sig)))
      (is (= "hello world" (:head sig))))
    (is (= 0 (:status (active/response-signature nil))))
    (let [ev (active/blind-sqli-evidence {:status 200 :body "aaaaaaaaaaaaaaaa"} {:status 500 :body "error"})]
      (is (string? ev))
      (is (some? (re-find #"boolean differential" ev))))
    (is (nil? (active/blind-sqli-evidence {:status 200 :body "same"} {:status 200 :body "same"})))))

(deftest blind-sqli-scan-test
  (testing "blind-sqli-scan with stub send-fn (exactly two sends)"
    (let [calls (atom 0)
          send-fn (fn [{:keys [url]}]
                    (swap! calls inc)
                    (if (some? (re-find #"zztrue" url))
                      {:status 200 :body "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
                      {:status 500 :body "error"}))
          f (active/blind-sqli-scan {:url "https://h/?q=1" :send-fn send-fn :param-name "q"})]
      (is (= 2 @calls))
      (is (some? f))
      (is (= 40012 (:rule-id f)))
      (is (= "CWE-89" (:cwe f)))
      (is (= "q" (:param f)))
      (is (some? (re-find #"boolean differential" (str (:evidence f))))))
    (let [send-fn (fn [_req] {:status 200 :body "same"})
          f (active/blind-sqli-scan {:url "https://h/?q=1" :send-fn send-fn :param-name "q"})]
      (is (nil? f)))
    (is (nil? (active/blind-sqli-scan {:url "https://h/" :send-fn nil :param-name "q"})))))

(deftest time-differential-test
  (testing "time-based differential (pure, no sleeping)"
    (is (true? (active/time-differential? 100 1500)))
    (is (true? (active/time-differential? 100 1200 1000)))
    (is (false? (active/time-differential? 100 500)))
    (is (false? (active/time-differential? nil 5000)))
    (is (false? (active/time-differential? 100 nil)))
    (let [ev (active/time-evidence 100 5000)]
      (is (string? ev))
      (is (some? (re-find #"time differential" ev))))
    (is (nil? (active/time-evidence 100 150)))
    (let [calls (atom 0)
          send-fn (fn [_req] (swap! calls inc) {:status 200 :body "ok"})
          f (active/time-sqli-scan {:send-fn send-fn :param-name "q" :baseline-ms 100 :probe-ms 5000})]
      (is (= 1 @calls))
      (is (some? f))
      (is (= "SQL Injection (time-based)" (:title f))))
    (let [send-fn (fn [_req] {:status 200 :body "ok"})
          f (active/time-sqli-scan {:send-fn send-fn :param-name "q" :baseline-ms 100 :probe-ms 150})]
      (is (nil? f)))))

(deftest check-dom-xss-sink-test
  (testing "DOM XSS sink flagged; benign mentions clean"
    (is (= 1 (count (filter #(re-find #"DOM XSS sink" (str (:title %))) (passive/check-dom-xss-sink {:url "https://h/"} {:body "el.innerHTML = location.hash"})))))
    (is (= 1 (count (filter #(re-find #"DOM XSS sink" (str (:title %))) (passive/check-dom-xss-sink {:url "https://h/"} {:body "document.write(userInput)"})))))
    (is (= 1 (count (filter #(re-find #"DOM XSS sink" (str (:title %))) (passive/check-dom-xss-sink {:url "https://h/"} {:body "eval(input)"})))))
    (is (= 1 (count (filter #(re-find #"DOM XSS sink" (str (:title %))) (passive/check-dom-xss-sink {:url "https://h/"} {:body "el.insertAdjacentHTML(\"beforeend\", data)"})))))
    (is (= 1 (count (filter #(re-find #"DOM XSS sink" (str (:title %))) (passive/check-dom-xss-sink {:url "https://h/"} {:body "setTimeout(\"alert(1)\", 100)"})))))
    (is (empty? (filter #(re-find #"DOM XSS sink" (str (:title %))) (passive/check-dom-xss-sink {:url "https://h/"} {:body "el.textContent = value"}))))
    (is (empty? (filter #(re-find #"DOM XSS sink" (str (:title %))) (passive/check-dom-xss-sink {:url "https://h/"} {:body "the innerHTML property is documented"}))))
    (let [f (first (filter #(re-find #"DOM XSS sink" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "el.innerHTML = location.hash"})))]
      (is (some? f))
      (is (= "40028" (:rule-id f)))
      (is (= "CWE-79" (:cwe f))))))

(deftest check-js-library-version-test
  (testing "outdated JS library flagged; modern clean"
    (is (= 1 (count (filter #(re-find #"Outdated jQuery" (str (:title %))) (passive/check-js-library-version {:url "https://h/"} {:body "<script src=\"jquery-1.12.4.min.js\">"})))))
    (is (= 1 (count (filter #(re-find #"Outdated jQuery" (str (:title %))) (passive/check-js-library-version {:url "https://h/"} {:body "<script src=\"jquery-3.4.1.min.js\">"})))))
    (is (= 1 (count (filter #(re-find #"Outdated Bootstrap" (str (:title %))) (passive/check-js-library-version {:url "https://h/"} {:body "<script src=\"bootstrap-3.4.1.min.js\">"})))))
    (is (= 1 (count (filter #(re-find #"Outdated AngularJS" (str (:title %))) (passive/check-js-library-version {:url "https://h/"} {:body "<script src=\"angular-1.7.9.min.js\">"})))))
    (is (empty? (filter #(re-find #"Outdated" (str (:title %))) (passive/check-js-library-version {:url "https://h/"} {:body "<script src=\"jquery-3.7.1.min.js\">"}))))
    (is (empty? (filter #(re-find #"Outdated" (str (:title %))) (passive/check-js-library-version {:url "https://h/"} {:body "<script src=\"bootstrap-5.3.0.min.js\">"}))))
    (let [f (first (filter #(re-find #"Outdated jQuery" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "jquery-1.11.1.js"})))]
      (is (some? f))
      (is (= "10003" (:rule-id f)))
      (is (= "CWE-1104" (:cwe f))))))

(deftest check-ssti-reflection-test
  (testing "SSTI evaluated marker flagged; plain numbers clean"
    (is (= 1 (count (filter #(re-find #"SSTI" (str (:title %))) (passive/check-ssti-reflection {:url "https://h/"} {:body "7*7 = <b>49</b>"})))))
    (is (empty? (filter #(re-find #"SSTI" (str (:title %))) (passive/check-ssti-reflection {:url "https://h/"} {:body "the answer is 49"}))))
    (is (empty? (filter #(re-find #"SSTI" (str (:title %))) (passive/check-ssti-reflection {:url "https://h/"} {:body "try 7*7 yourself"}))))
    (let [f (first (filter #(re-find #"SSTI" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "7*7 = <b>49</b>"})))]
      (is (some? f))
      (is (= "40029" (:rule-id f)))
      (is (= "CWE-94" (:cwe f))))))

(deftest check-sourcemap-exposure-test
  (testing "source map referenced flagged; no map clean"
    (is (= 1 (count (filter #(re-find #"Source map" (str (:title %))) (passive/check-sourcemap-exposure {:url "https://h/"} {:body "//# sourceMappingURL=app.js.map"})))))
    (is (empty? (filter #(re-find #"Source map" (str (:title %))) (passive/check-sourcemap-exposure {:url "https://h/"} {:body "<script src=\"app.js\">"}))))
    (let [f (first (filter #(re-find #"Source map" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "sourceMappingURL=main.map"})))]
      (is (some? f))
      (is (= "40030" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-dotenv-exposure-test
  (testing "raw dotenv body flagged; normal HTML clean"
    (let [env "APP_ENV=production\nDB_PASSWORD=hunter2\nSECRET_KEY=abc123\nDEBUG=true\nDB_HOST=localhost\n"]
      (is (= 1 (count (filter #(re-find #"(?i)Dotenv" (str (:title %))) (passive/check-dotenv-exposure {:url "https://h/"} {:body env}))))))
    (is (empty? (filter #(re-find #"(?i)Dotenv" (str (:title %))) (passive/check-dotenv-exposure {:url "https://h/"} {:body "<html>enter your password</html>"}))))
    (is (empty? (filter #(re-find #"(?i)Dotenv" (str (:title %))) (passive/check-dotenv-exposure {:url "https://h/"} {:body "API=1\nMODE=2\n"}))))
    (let [env "APP_ENV=production\nDB_PASSWORD=hunter2\nSECRET_KEY=abc123\nDEBUG=true\nDB_HOST=localhost\n"
          f (first (filter #(re-find #"(?i)Dotenv" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body env})))]
      (is (some? f))
      (is (= "40031" (:rule-id f)))
      (is (= "CWE-538" (:cwe f))))))

(deftest check-git-exposure-test
  (testing "git config markers flagged; benign pages clean"
    (is (= 1 (count (filter #(re-find #"(?i)Git repository" (str (:title %))) (passive/check-git-exposure {:url "https://h/"} {:body "ref: refs/heads/main\nrepositoryformatversion = 0\n"})))))
    (is (empty? (filter #(re-find #"(?i)Git repository" (str (:title %))) (passive/check-git-exposure {:url "https://h/"} {:body "<html>hello</html>"}))))
    (is (empty? (filter #(re-find #"(?i)Git repository" (str (:title %))) (passive/check-git-exposure {:url "https://h/"} {:body "the [core] module"}))))
    (let [f (first (filter #(re-find #"(?i)Git repository" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "[core]\nrepositoryformatversion = 0\n"})))]
      (is (some? f))
      (is (= "40032" (:rule-id f)))
      (is (= "CWE-538" (:cwe f))))))

(deftest check-backup-exposure-test
  (testing "SQL dump / archive markers flagged; normal pages clean"
    (is (= 1 (count (filter #(re-find #"(?i)Backup/archive" (str (:title %))) (passive/check-backup-exposure {:url "https://h/"} {:body "-- MySQL dump 10.13\nCREATE TABLE users"})))))
    (is (= 1 (count (filter #(re-find #"(?i)Backup/archive" (str (:title %))) (passive/check-backup-exposure {:url "https://h/"} {:body "PK\u0003\u0004 binary"})))))
    (is (empty? (filter #(re-find #"(?i)Backup/archive" (str (:title %))) (passive/check-backup-exposure {:url "https://h/"} {:body "<html>hello</html>"}))))
    (let [f (first (filter #(re-find #"(?i)Backup/archive" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "-- MySQL dump 10.13"})))]
      (is (some? f))
      (is (= "40033" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-phpinfo-exposure-test
  (testing "phpinfo markers flagged; benign pages clean"
    (is (= 1 (count (filter #(re-find #"(?i)phpinfo" (str (:title %))) (passive/check-phpinfo-exposure {:url "https://h/"} {:body "phpinfo()\nPHP Version 8.1.2"})))))
    (is (= 1 (count (filter #(re-find #"(?i)phpinfo" (str (:title %))) (passive/check-phpinfo-exposure {:url "https://h/"} {:body "Loaded modules: Core, curl"})))))
    (is (empty? (filter #(re-find #"(?i)phpinfo" (str (:title %))) (passive/check-phpinfo-exposure {:url "https://h/"} {:body "<html>hello</html>"}))))
    (is (empty? (filter #(re-find #"(?i)phpinfo" (str (:title %))) (passive/check-phpinfo-exposure {:url "https://h/"} {:body "PHP Version is documented"}))))
    (let [f (first (filter #(re-find #"(?i)phpinfo" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "phpinfo()\nPHP Version 8.1.2"})))]
      (is (some? f))
      (is (= "40034" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-stacktrace-exposure-test
  (testing "stack trace markers flagged; generic pages clean"
    (is (= 1 (count (filter #(re-find #"(?i)Stack trace" (str (:title %))) (passive/check-stacktrace-exposure {:url "https://h/"} {:body "Traceback (most recent call last):\n File \"app.py\", line 1"})))))
    (is (= 1 (count (filter #(re-find #"(?i)Stack trace" (str (:title %))) (passive/check-stacktrace-exposure {:url "https://h/"} {:body "Exception in thread \"main\" java.lang.NullPointerException\n at com.example.App.main(App.java:42)"})))))
    (is (= 1 (count (filter #(re-find #"(?i)Stack trace" (str (:title %))) (passive/check-stacktrace-exposure {:url "https://h/"} {:body "TypeError: Cannot read properties\n at Object.<anonymous> (/app/index.js:10:5)"})))))
    (is (empty? (filter #(re-find #"(?i)Stack trace" (str (:title %))) (passive/check-stacktrace-exposure {:url "https://h/"} {:body "<html>500 Internal Server Error</html>"}))))
    (let [f (first (filter #(re-find #"(?i)Stack trace" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 500 :headers {} :body "Traceback (most recent call last):"})))]
      (is (some? f))
      (is (= "40035" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-password-in-url-test
  (testing "password/token param in URL flagged; normal URLs clean"
    (is (= 1 (count (filter #(re-find #"(?i)Sensitive parameter" (str (:title %))) (passive/check-password-in-url {:url "https://h/login?password=hunter2"} {:body ""})))))
    (is (= 1 (count (filter #(re-find #"(?i)Sensitive parameter" (str (:title %))) (passive/check-password-in-url {:url "https://h/api?api_key=abc123"} {:body ""})))))
    (is (empty? (filter #(re-find #"(?i)Sensitive parameter" (str (:title %))) (passive/check-password-in-url {:url "https://h/search?q=hello&page=2"} {:body ""}))))
    (let [f (first (filter #(re-find #"(?i)Sensitive parameter" (str (:title %))) (passive/passive-scan {:url "https://h/?pwd=secret"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40036" (:rule-id f)))
      (is (= "CWE-359" (:cwe f))))))

(deftest check-url-credentials-test
  (testing "userinfo in URL flagged; normal URLs clean"
    (is (= 1 (count (filter #(re-find #"(?i)Credentials" (str (:title %))) (passive/check-url-credentials {:url "https://user:pass@h/"} {:body ""})))))
    (is (empty? (filter #(re-find #"(?i)Credentials" (str (:title %))) (passive/check-url-credentials {:url "https://h/path@foo"} {:body ""}))))
    (is (empty? (filter #(re-find #"(?i)Credentials" (str (:title %))) (passive/check-url-credentials {:url "https://h/"} {:body ""}))))
    (let [f (first (filter #(re-find #"(?i)Credentials" (str (:title %))) (passive/passive-scan {:url "http://admin:secret@h/"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40037" (:rule-id f)))
      (is (= "CWE-359" (:cwe f))))))

(deftest check-email-disclosure-test
  (testing "3+ distinct emails flagged; 1-2 clean"
    (is (= 1 (count (filter #(re-find #"(?i)Email addresses" (str (:title %))) (passive/check-email-disclosure {:url "https://h/"} {:body "a@x.co b@x.co c@x.co"})))))
    (is (empty? (filter #(re-find #"(?i)Email addresses" (str (:title %))) (passive/check-email-disclosure {:url "https://h/"} {:body "info@example.com"}))))
    (is (empty? (filter #(re-find #"(?i)Email addresses" (str (:title %))) (passive/check-email-disclosure {:url "https://h/"} {:body "a@x.co b@x.co"}))))
    (let [f (first (filter #(re-find #"(?i)Email addresses" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "a@x.co b@x.co c@x.co d@x.co"})))]
      (is (some? f))
      (is (= "40038" (:rule-id f)))
      (is (= "CWE-359" (:cwe f))))))

(deftest check-login-autocomplete-test
  (testing "password field without autocomplete=off flagged; with off clean"
    (is (= 1 (count (filter #(re-find #"(?i)autocomplete" (str (:title %))) (passive/check-login-autocomplete {:url "https://h/"} {:body "<input type=\"password\" name=\"p\">"})))))
    (is (empty? (filter #(re-find #"(?i)autocomplete" (str (:title %))) (passive/check-login-autocomplete {:url "https://h/"} {:body "<input type=\"password\" autocomplete=\"off\">"}))))
    (is (empty? (filter #(re-find #"(?i)autocomplete" (str (:title %))) (passive/check-login-autocomplete {:url "https://h/"} {:body "<input type=\"text\">"}))))
    (let [f (first (filter #(re-find #"(?i)autocomplete" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "<form><input type=password></form>"})))]
      (is (some? f))
      (is (= "40039" (:rule-id f)))
      (is (= "CWE-359" (:cwe f))))))

(deftest check-internal-ip-disclosure-test
  (testing "private IPs flagged; public IP clean"
    (is (= 1 (count (filter #(re-find #"(?i)Internal IP" (str (:title %))) (passive/check-internal-ip-disclosure {:url "https://h/"} {:body "db at 192.168.1.10:5432"})))))
    (is (= 1 (count (filter #(re-find #"(?i)Internal IP" (str (:title %))) (passive/check-internal-ip-disclosure {:url "https://h/"} {:body "10.0.0.1"})))))
    (is (= 1 (count (filter #(re-find #"(?i)Internal IP" (str (:title %))) (passive/check-internal-ip-disclosure {:url "https://h/"} {:body "172.16.0.5"})))))
    (is (empty? (filter #(re-find #"(?i)Internal IP" (str (:title %))) (passive/check-internal-ip-disclosure {:url "https://h/"} {:body "8.8.8.8"}))))
    (is (empty? (filter #(re-find #"(?i)Internal IP" (str (:title %))) (passive/check-internal-ip-disclosure {:url "https://h/"} {:body "172.32.0.1"}))))
    (let [f (first (filter #(re-find #"(?i)Internal IP" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "upstream 127.0.0.1"})))]
      (is (some? f))
      (is (= "40040" (:rule-id f)))
      (is (= "CWE-200" (:cwe f))))))

(deftest check-internal-hostname-test
  (testing "internal hostnames flagged; public hostnames clean"
    (is (= 1 (count (filter #(re-find #"(?i)Internal hostname" (str (:title %))) (passive/check-internal-hostname {:url "https://h/"} {:body "api.db.internal:5432"})))))
    (is (= 1 (count (filter #(re-find #"(?i)Internal hostname" (str (:title %))) (passive/check-internal-hostname {:url "https://h/"} {:body "printer.local"})))))
    (is (empty? (filter #(re-find #"(?i)Internal hostname" (str (:title %))) (passive/check-internal-hostname {:url "https://h/"} {:body "api.example.com"}))))
    (is (empty? (filter #(re-find #"(?i)Internal hostname" (str (:title %))) (passive/check-internal-hostname {:url "https://h/"} {:body "the local store"}))))
    (let [f (first (filter #(re-find #"(?i)Internal hostname" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "cache.intranet"})))]
      (is (some? f))
      (is (= "40041" (:rule-id f)))
      (is (= "CWE-200" (:cwe f))))))

(deftest check-jwt-exposure-test
  (testing "JWT tokens flagged; plain text clean"
    (is (= 1 (count (filter #(re-find #"(?i)JWT" (str (:title %))) (passive/check-jwt-exposure {:url "https://h/"} {:body "token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"})))))
    (is (= 1 (count (filter #(re-find #"(?i)JWT" (str (:title %))) (passive/check-jwt-exposure {:url "https://h/?t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123456"} {:body ""})))))
    (is (empty? (filter #(re-find #"(?i)JWT" (str (:title %))) (passive/check-jwt-exposure {:url "https://h/"} {:body "the token is secret now"}))))
    (let [f (first (filter #(re-find #"(?i)JWT" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123456"})))]
      (is (some? f))
      (is (= "40042" (:rule-id f)))
      (is (= "CWE-798" (:cwe f))))))

(deftest check-apikey-exposure-test
  (testing "provider key shapes flagged; normal text clean"
    (is (= 1 (count (filter #(re-find #"(?i)API key" (str (:title %))) (passive/check-apikey-exposure {:url "https://h/"} {:body "key AKIAIOSFODNN7EXAMPLE"})))))
    (is (= 1 (count (filter #(re-find #"(?i)API key" (str (:title %))) (passive/check-apikey-exposure {:url "https://h/"} {:body "AIzaSyA-1234567890abcdefghijklmnopqrstuv"})))))
    (is (= 1 (count (filter #(re-find #"(?i)API key" (str (:title %))) (passive/check-apikey-exposure {:url "https://h/"} {:body "ghp_1234567890abcdefghijklmnopqrstuvwxQRST"})))))
    (is (empty? (filter #(re-find #"(?i)API key" (str (:title %))) (passive/check-apikey-exposure {:url "https://h/"} {:body "the api key is required"}))))
    (let [f (first (filter #(re-find #"(?i)API key" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "sk-live-1234567890abcdefghijklmnop"})))]
      (is (some? f))
      (is (= "40043" (:rule-id f)))
      (is (= "CWE-798" (:cwe f))))))

(deftest check-private-key-exposure-test
  (testing "PEM blocks flagged; other text clean"
    (is (= 1 (count (filter #(re-find #"(?i)Private key" (str (:title %))) (passive/check-private-key-exposure {:url "https://h/"} {:body "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."})))))
    (is (= 1 (count (filter #(re-find #"(?i)Private key" (str (:title %))) (passive/check-private-key-exposure {:url "https://h/"} {:body "-----BEGIN PRIVATE KEY-----"})))))
    (is (empty? (filter #(re-find #"(?i)Private key" (str (:title %))) (passive/check-private-key-exposure {:url "https://h/"} {:body "-----BEGIN CERTIFICATE-----"}))))
    (is (empty? (filter #(re-find #"(?i)Private key" (str (:title %))) (passive/check-private-key-exposure {:url "https://h/"} {:body "hello"}))))
    (let [f (first (filter #(re-find #"(?i)Private key" (str (:title %))) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "-----BEGIN OPENSSH PRIVATE KEY-----"})))]
      (is (some? f))
      (is (= "40044" (:rule-id f)))
      (is (= "CWE-798" (:cwe f))))))

(deftest check-cookie-attributes-test
  (testing "cookies missing HttpOnly/Secure flagged; full attrs clean"
    (is (= 1 (count (filter #(re-find #"(?i)Cookie missing" (str (:title %))) (passive/check-cookie-attributes {:url "https://h/"} {:headers {"set-cookie" "sid=abc; Path=/"} :body ""})))))
    (is (= 1 (count (filter #(re-find #"(?i)Cookie missing" (str (:title %))) (passive/check-cookie-attributes {:url "https://h/"} {:headers {"set-cookie" "sid=abc; HttpOnly"} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)Cookie missing" (str (:title %))) (passive/check-cookie-attributes {:url "https://h/"} {:headers {"set-cookie" "sid=abc; Secure; HttpOnly; Path=/"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)Cookie missing" (str (:title %))) (passive/check-cookie-attributes {:url "https://h/"} {:headers {} :body ""}))))
    (let [f (first (filter #(= "40045" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {"set-cookie" "sid=abc"} :body ""})))]
      (is (some? f))
      (is (= "40045" (:rule-id f)))
      (is (= "CWE-1004" (:cwe f))))))

(deftest check-cookie-samesite-test
  (testing "cookies without SameSite flagged; with SameSite clean"
    (is (= 1 (count (filter #(re-find #"(?i)SameSite" (str (:title %))) (passive/check-cookie-samesite {:url "https://h/"} {:headers {"set-cookie" "sid=abc; Secure; HttpOnly"} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)SameSite" (str (:title %))) (passive/check-cookie-samesite {:url "https://h/"} {:headers {"set-cookie" "sid=abc; SameSite=Lax"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)SameSite" (str (:title %))) (passive/check-cookie-samesite {:url "https://h/"} {:headers {} :body ""}))))
    (let [f (first (filter #(= "40046" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {"set-cookie" "sid=abc"} :body ""})))]
      (is (some? f))
      (is (= "40046" (:rule-id f)))
      (is (= "CWE-1004" (:cwe f))))))

(deftest check-missing-sri-test
  (testing "external script w/o integrity flagged; local/inline/SRI clean"
    (is (= 1 (count (filter #(re-find #"(?i)Subresource Integrity" (str (:title %))) (passive/check-missing-sri {:url "https://h/"} {:body "<script src=\"https://cdn.example.com/a.js\"></script>"})))))
    (is (empty? (filter #(re-find #"(?i)Subresource Integrity" (str (:title %))) (passive/check-missing-sri {:url "https://h/"} {:body "<script src=\"/assets/app.js\"></script>"}))))
    (is (empty? (filter #(re-find #"(?i)Subresource Integrity" (str (:title %))) (passive/check-missing-sri {:url "https://h/"} {:body "<script src=\"https://cdn.example.com/a.js\" integrity=\"sha384-abc\"></script>"}))))
    (is (empty? (filter #(re-find #"(?i)Subresource Integrity" (str (:title %))) (passive/check-missing-sri {:url "https://h/"} {:body "<script>var x=1;</script>"}))))
    (let [f (first (filter #(= "40047" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "<script src=\"https://cdn.example.com/a.js\"></script>"})))]
      (is (some? f))
      (is (= "40047" (:rule-id f)))
      (is (= "CWE-829" (:cwe f))))))

(deftest check-tabnabbing-test
  (testing "target=_blank w/o noopener flagged; noopener/self clean"
    (is (= 1 (count (filter #(re-find #"(?i)noopener" (str (:title %))) (passive/check-tabnabbing {:url "https://h/"} {:body "<a href=\"https://x\" target=\"_blank\">x</a>"})))))
    (is (empty? (filter #(re-find #"(?i)noopener" (str (:title %))) (passive/check-tabnabbing {:url "https://h/"} {:body "<a href=\"https://x\" target=\"_blank\" rel=\"noopener\">x</a>"}))))
    (is (empty? (filter #(re-find #"(?i)noopener" (str (:title %))) (passive/check-tabnabbing {:url "https://h/"} {:body "<a href=\"/y\">y</a>"}))))
    (let [f (first (filter #(= "40048" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "<a href=\"https://x\" target=\"_blank\">x</a>"})))]
      (is (some? f))
      (is (= "40048" (:rule-id f)))
      (is (= "CWE-1021" (:cwe f))))))

(deftest check-mixed-content-test
  (testing "http refs on https flagged; http pages / https-only clean"
    (is (= 1 (count (filter #(re-find #"(?i)Mixed content" (str (:title %))) (passive/check-mixed-content {:url "https://h/"} {:body "<img src=\"http://cdn.example.com/a.png\">"})))))
    (is (empty? (filter #(re-find #"(?i)Mixed content" (str (:title %))) (passive/check-mixed-content {:url "http://h/"} {:body "<img src=\"http://cdn.example.com/a.png\">"}))))
    (is (empty? (filter #(re-find #"(?i)Mixed content" (str (:title %))) (passive/check-mixed-content {:url "https://h/"} {:body "<img src=\"https://cdn.example.com/a.png\">"}))))
    (let [f (first (filter #(= "40049" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "<a href=\"http://x.example\">x</a>"})))]
      (is (some? f))
      (is (= "40049" (:rule-id f)))
      (is (= "CWE-319" (:cwe f))))))

(deftest check-insecure-websocket-test
  (testing "ws:// on https flagged; wss/http pages clean"
    (is (= 1 (count (filter #(re-find #"(?i)WebSocket" (str (:title %))) (passive/check-insecure-websocket {:url "https://h/"} {:body "new WebSocket(\"ws://chat.example/socket\")"})))))
    (is (empty? (filter #(re-find #"(?i)WebSocket" (str (:title %))) (passive/check-insecure-websocket {:url "https://h/"} {:body "new WebSocket(\"wss://chat.example/socket\")"}))))
    (is (empty? (filter #(re-find #"(?i)WebSocket" (str (:title %))) (passive/check-insecure-websocket {:url "http://h/"} {:body "new WebSocket(\"ws://chat.example/socket\")"}))))
    (let [f (first (filter #(= "40050" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "ws://x.example/sock"})))]
      (is (some? f))
      (is (= "40050" (:rule-id f)))
      (is (= "CWE-319" (:cwe f))))))

(deftest check-cookie-long-expiry-test
  (testing "year 2035+ expiry flagged; near/short clean"
    (is (= 1 (count (filter #(re-find #"(?i)excessive expiry" (str (:title %))) (passive/check-cookie-long-expiry {:url "https://h/"} {:headers {"set-cookie" "sid=abc; Expires=Wed, 01 Jan 2040 00:00:00 GMT"} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)excessive expiry" (str (:title %))) (passive/check-cookie-long-expiry {:url "https://h/"} {:headers {"set-cookie" "sid=abc; Expires=Wed, 01 Jan 2027 00:00:00 GMT"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)excessive expiry" (str (:title %))) (passive/check-cookie-long-expiry {:url "https://h/"} {:headers {"set-cookie" "sid=abc; Max-Age=3600"} :body ""}))))
    (let [f (first (filter #(= "40051" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {"set-cookie" "sid=abc; Expires=Fri, 01 Jan 2049 00:00:00 GMT"} :body ""})))]
      (is (some? f))
      (is (= "40051" (:rule-id f)))
      (is (= "CWE-1004" (:cwe f))))))

(deftest check-clickjacking-test
  (testing "no XFO/CSP ancestors flagged; either header clean"
    (is (= 1 (count (filter #(re-find #"(?i)clickjacking" (str (:title %))) (passive/check-clickjacking {:url "https://h/"} {:headers {} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)clickjacking" (str (:title %))) (passive/check-clickjacking {:url "https://h/"} {:headers {"x-frame-options" "SAMEORIGIN"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)clickjacking" (str (:title %))) (passive/check-clickjacking {:url "https://h/"} {:headers {"content-security-policy" "frame-ancestors 'self'"} :body ""}))))
    (let [f (first (filter #(= "40052" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40052" (:rule-id f)))
      (is (= "CWE-1021" (:cwe f))))))

(deftest check-hsts-test
  (testing "https w/o HSTS flagged; HSTS present / http clean"
    (is (= 1 (count (filter #(re-find #"(?i)Strict-Transport" (str (:title %))) (passive/check-hsts {:url "https://h/"} {:headers {} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)Strict-Transport" (str (:title %))) (passive/check-hsts {:url "https://h/"} {:headers {"strict-transport-security" "max-age=31536000; includeSubDomains"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)Strict-Transport" (str (:title %))) (passive/check-hsts {:url "http://h/"} {:headers {} :body ""}))))
    (let [f (first (filter #(= "40053" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40053" (:rule-id f)))
      (is (= "CWE-319" (:cwe f))))))

(deftest check-nosniff-test
  (testing "missing/non-nosniff flagged; nosniff clean"
    (is (= 1 (count (filter #(re-find #"(?i)nosniff" (str (:title %))) (passive/check-nosniff {:url "https://h/"} {:headers {} :body ""})))))
    (is (= 1 (count (filter #(re-find #"(?i)nosniff" (str (:title %))) (passive/check-nosniff {:url "https://h/"} {:headers {"x-content-type-options" "sameorigin"} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)nosniff" (str (:title %))) (passive/check-nosniff {:url "https://h/"} {:headers {"x-content-type-options" "nosniff"} :body ""}))))
    (let [f (first (filter #(= "40054" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40054" (:rule-id f)))
      (is (= "CWE-693" (:cwe f))))))

(deftest check-referrer-policy-test
  (testing "missing flagged; present clean"
    (is (= 1 (count (filter #(re-find #"(?i)Referrer-Policy" (str (:title %))) (passive/check-referrer-policy {:url "https://h/"} {:headers {} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)Referrer-Policy" (str (:title %))) (passive/check-referrer-policy {:url "https://h/"} {:headers {"referrer-policy" "no-referrer"} :body ""}))))
    (let [f (first (filter #(= "40055" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40055" (:rule-id f)))
      (is (= "CWE-693" (:cwe f))))))

(deftest check-permissions-policy-test
  (testing "missing flagged; present clean"
    (is (= 1 (count (filter #(re-find #"(?i)Permissions-Policy" (str (:title %))) (passive/check-permissions-policy {:url "https://h/"} {:headers {} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)Permissions-Policy" (str (:title %))) (passive/check-permissions-policy {:url "https://h/"} {:headers {"permissions-policy" "camera=(), microphone=()"} :body ""}))))
    (let [f (first (filter #(= "40056" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40056" (:rule-id f)))
      (is (= "CWE-693" (:cwe f))))))

(deftest check-http-redirect-test
  (testing "http refresh on https flagged; https/http-page clean"
    (is (= 1 (count (filter #(re-find #"(?i)HTTP redirect" (str (:title %))) (passive/check-http-redirect {:url "https://h/"} {:body "<meta http-equiv=\"refresh\" content=\"0;url=http://x.example/\">"})))))
    (is (empty? (filter #(re-find #"(?i)HTTP redirect" (str (:title %))) (passive/check-http-redirect {:url "https://h/"} {:body "<meta http-equiv=\"refresh\" content=\"0;url=https://x.example/\">"}))))
    (is (empty? (filter #(re-find #"(?i)HTTP redirect" (str (:title %))) (passive/check-http-redirect {:url "http://h/"} {:body "<meta http-equiv=\"refresh\" content=\"0;url=http://x.example/\">"}))))
    (let [f (first (filter #(= "40057" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "<meta http-equiv=\"refresh\" content=\"0;url=http://x.example/\">"})))]
      (is (some? f))
      (is (= "40057" (:rule-id f)))
      (is (= "CWE-319" (:cwe f))))))

(deftest check-csp-unsafe-inline-test
  (testing "unsafe-inline flagged; strict/absent clean"
    (is (= 1 (count (filter #(re-find #"(?i)unsafe-inline" (str (:title %))) (passive/check-csp-unsafe-inline {:url "https://h/"} {:headers {"content-security-policy" "script-src 'unsafe-inline'"} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)unsafe-inline" (str (:title %))) (passive/check-csp-unsafe-inline {:url "https://h/"} {:headers {"content-security-policy" "default-src 'self'"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)unsafe-inline" (str (:title %))) (passive/check-csp-unsafe-inline {:url "https://h/"} {:headers {} :body ""}))))
    (let [f (first (filter #(= "40058" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {"content-security-policy" "style-src 'unsafe-inline'"} :body ""})))]
      (is (some? f))
      (is (= "40058" (:rule-id f)))
      (is (= "CWE-693" (:cwe f))))))

(deftest check-csp-missing-test
  (testing "no CSP flagged; CSP/report-only clean"
    (is (= 1 (count (filter #(re-find #"(?i)Missing Content-Security" (str (:title %))) (passive/check-csp-missing {:url "https://h/"} {:headers {} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)Missing Content-Security" (str (:title %))) (passive/check-csp-missing {:url "https://h/"} {:headers {"content-security-policy" "default-src 'self'"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)Missing Content-Security" (str (:title %))) (passive/check-csp-missing {:url "https://h/"} {:headers {"content-security-policy-report-only" "default-src 'self'"} :body ""}))))
    (let [f (first (filter #(= "40059" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40059" (:rule-id f)))
      (is (= "CWE-693" (:cwe f))))))

(deftest check-form-http-action-test
  (testing "http form action on https flagged; https/http-page clean"
    (is (= 1 (count (filter #(re-find #"(?i)Form submits" (str (:title %))) (passive/check-form-http-action {:url "https://h/"} {:body "<form action=\"http://x.example/login\" method=\"post\">"})))))
    (is (empty? (filter #(re-find #"(?i)Form submits" (str (:title %))) (passive/check-form-http-action {:url "https://h/"} {:body "<form action=\"https://x.example/login\" method=\"post\">"}))))
    (is (empty? (filter #(re-find #"(?i)Form submits" (str (:title %))) (passive/check-form-http-action {:url "http://h/"} {:body "<form action=\"http://x.example/login\">"}))))
    (let [f (first (filter #(= "40060" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "<form action=\"http://x.example/login\">"})))]
      (is (some? f))
      (is (= "40060" (:rule-id f)))
      (is (= "CWE-319" (:cwe f))))))

(deftest check-dom-open-redirect-test
  (testing "location.hash redirect flagged; static/allowlist clean"
    (is (= 1 (count (filter #(re-find #"(?i)open redirect" (str (:title %))) (passive/check-dom-open-redirect {:url "https://h/"} {:body "location.href = location.hash"})))))
    (is (empty? (filter #(re-find #"(?i)open redirect" (str (:title %))) (passive/check-dom-open-redirect {:url "https://h/"} {:body "location.href = \"/home\""}))))
    (is (empty? (filter #(re-find #"(?i)open redirect" (str (:title %))) (passive/check-dom-open-redirect {:url "https://h/"} {:body "var next = \"/ok\"; if(next.startsWith(\"/\")) location.href = next;"}))))
    (let [f (first (filter #(= "40061" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "location.assign(location.search)"})))]
      (is (some? f))
      (is (= "40061" (:rule-id f)))
      (is (= "CWE-601" (:cwe f))))))

(deftest check-postmessage-wildcard-test
  (testing "wildcard targetOrigin flagged; explicit clean"
    (is (= 1 (count (filter #(re-find #"(?i)postMessage" (str (:title %))) (passive/check-postmessage-wildcard {:url "https://h/"} {:body "w.postMessage({t:1}, \"*\")"})))))
    (is (empty? (filter #(re-find #"(?i)postMessage" (str (:title %))) (passive/check-postmessage-wildcard {:url "https://h/"} {:body "w.postMessage({t:1}, \"https://app.example\")"}))))
    (is (empty? (filter #(re-find #"(?i)postMessage" (str (:title %))) (passive/check-postmessage-wildcard {:url "https://h/"} {:body "window.addEventListener(\"message\", handler);"}))))
    (let [f (first (filter #(= "40062" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "iframe.contentWindow.postMessage(data, '*')"})))]
      (is (some? f))
      (is (= "40062" (:rule-id f)))
      (is (= "CWE-79" (:cwe f))))))


(deftest check-viewport-zoom-test
  (testing "maximum-scale/user-scalable flagged; default clean"
    (is (= 1 (count (filter #(re-find #"(?i)zoom" (str (:title %))) (passive/check-viewport-zoom {:url "https://h/"} {:body "<meta name=\"viewport\" content=\"width=device-width, maximum-scale=1\">"})))))
    (is (= 1 (count (filter #(re-find #"(?i)zoom" (str (:title %))) (passive/check-viewport-zoom {:url "https://h/"} {:body "<meta name=\"viewport\" content=\"width=device-width, user-scalable=no\">"})))))
    (is (empty? (filter #(re-find #"(?i)zoom" (str (:title %))) (passive/check-viewport-zoom {:url "https://h/"} {:body "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"}))))
    (let [f (first (filter #(= "40063" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "<meta content=\"maximum-scale=1\">"})))]
      (is (some? f))
      (is (= "40063" (:rule-id f)))
      (is (= "CWE-693" (:cwe f))))))

(deftest union-probe-test
  (testing "union probe helpers: params, evidence, scan"
    (is (= "' UNION SELECT 1--" (get (active/union-probe-params "q") "q")))
    (is (nil? (active/union-evidence "hello" "hello")))
    (is (some? (active/union-evidence "hello" "UNIONMARKER echoed")))
    (let [f (active/union-sqli-scan {:url "https://h/s.php" :param-name "q"
                                      :send-fn (fn [_] {:status 200 :body "UNIONMARKER"})
                                      :baseline-body "hello"})]
      (is (some? f))
      (is (= 40013 (:rule-id f)))
      (is (= "CWE-89" (:cwe f))))
    (let [f (active/union-sqli-scan {:url "https://h/s.php" :param-name "q"
                                      :send-fn (fn [_] {:status 200 :body "no marker"})
                                      :baseline-body "hello"})]
      (is (nil? f)))))

(deftest error-sqli-evidence-test
  (testing "db signature yields evidence; clean body yields nil"
    (is (some? (active/error-sqli-evidence "You have an error in your SQL syntax; check the manual")))
    (is (some? (active/error-sqli-evidence "SQLSTATE[HY000] error")))
    (is (some? (active/error-sqli-evidence "ORA-00933: SQL command not properly ended")))
    (is (nil? (active/error-sqli-evidence "hello world")))))

(deftest reflection-evidence-test
  (testing "marker reflection yields evidence; absent yields nil"
    (is (some? (active/reflection-evidence "<div>zz9marker</div>" "zz9marker")))
    (is (nil? (active/reflection-evidence "<div>hello</div>" "zz9marker")))
    (is (nil? (active/reflection-evidence "<div>zz9marker</div>" nil)))))

(deftest xss-reflection-scan-test
  (testing "xss reflection scan: reflected marker yields finding"
    (let [f (active/xss-reflection-scan {:url "https://h/q.php" :param-name "q"
                                          :send-fn (fn [_] {:status 200 :body "<div>zz9marker</div>"})})]
      (is (some? f))
      (is (= 40012 (:rule-id f)))
      (is (= "CWE-79" (:cwe f))))
    (let [f (active/xss-reflection-scan {:url "https://h/q.php" :param-name "q"
                                          :send-fn (fn [_] {:status 200 :body "no reflection"})})]
      (is (nil? f)))))

(deftest ssti-scan-test
  (testing "ssti probe: evaluation 49 yields finding"
    (let [f (active/ssti-scan {:url "https://h/t.php" :param-name "q"
                                :send-fn (fn [_] {:status 200 :body "result: 49"})
                                :baseline-body "hello"})]
      (is (some? f))
      (is (= 40029 (:rule-id f)))
      (is (= "CWE-94" (:cwe f))))
    (let [f (active/ssti-scan {:url "https://h/t.php" :param-name "q"
                                :send-fn (fn [_] {:status 200 :body "no eval"})
                                :baseline-body "hello"})]
      (is (nil? f)))))

(deftest traversal-scan-test
  (testing "traversal probe: marker listed yields finding"
    (let [f (active/traversal-scan {:url "https://h/f.php" :send-fn (fn [_] {:status 200 :body "zz9traversal"})})]
      (is (some? f))
      (is (= 40066 (:rule-id f)))
      (is (= "CWE-22" (:cwe f))))
    (let [f (active/traversal-scan {:url "https://h/f.php" :send-fn (fn [_] {:status 404 :body "not found"})})]
      (is (nil? f)))))

(deftest xxe-scan-test
  (testing "xxe probe: entity expansion yields finding"
    (let [f (active/xxe-scan {:url "https://h/x.php"
                               :send-fn (fn [_] {:status 200 :body "<x>zz9xxe</x>"})
                               :baseline-body "hello"})]
      (is (some? f))
      (is (= 40067 (:rule-id f)))
      (is (= "CWE-611" (:cwe f))))
    (let [f (active/xxe-scan {:url "https://h/x.php"
                               :send-fn (fn [_] {:status 200 :body "rejected"})
                               :baseline-body "hello"})]
      (is (nil? f)))))

(deftest cmdi-scan-test
  (testing "cmdi probe: echo marker yields finding"
    (let [f (active/cmdi-scan {:url "https://h/c.php" :param-name "q"
                                :send-fn (fn [_] {:status 200 :body "zz9cmdi"})
                                :baseline-body "hello"})]
      (is (some? f))
      (is (= 40068 (:rule-id f)))
      (is (= "CWE-78" (:cwe f))))
    (let [f (active/cmdi-scan {:url "https://h/c.php" :param-name "q"
                                :send-fn (fn [_] {:status 200 :body "clean"})
                                :baseline-body "hello"})]
      (is (nil? f)))))

(deftest open-redirect-scan-test
  (testing "open redirect probe: off-site location yields finding"
    (let [f (active/open-redirect-scan {:url "https://h/r.php" :param-name "next"
                                         :send-fn (fn [_] {:status 302 :headers {"Location" "//evil.example/path"} :body ""})})]
      (is (some? f))
      (is (= 40069 (:rule-id f)))
      (is (= "CWE-601" (:cwe f))))
    (let [f (active/open-redirect-scan {:url "https://h/r.php" :param-name "next"
                                         :send-fn (fn [_] {:status 200 :headers {} :body "ok"})})]
      (is (nil? f)))))

(deftest ldap-scan-test
  (testing "ldap probe: inflated response yields finding"
    (let [f (active/ldap-scan {:url "https://h/l.php" :param-name "q"
                                :send-fn (fn [_] {:status 200 :body (apply str (repeat 500 "x"))})
                                :baseline-body "hello"})]
      (is (some? f))
      (is (= 40070 (:rule-id f)))
      (is (= "CWE-90" (:cwe f))))
    (let [f (active/ldap-scan {:url "https://h/l.php" :param-name "q"
                                :send-fn (fn [_] {:status 200 :body "small"})
                                :baseline-body "hello"})]
      (is (nil? f)))))

(deftest crlf-scan-test
  (testing "crlf probe: reflected header yields finding"
    (let [f (active/crlf-scan {:url "https://h/c.php" :param-name "q"
                                :send-fn (fn [_] {:status 200 :headers {"X-Zz9-Probe" "zz9crlf"} :body ""})})]
      (is (some? f))
      (is (= 40071 (:rule-id f)))
      (is (= "CWE-113" (:cwe f))))
    (let [f (active/crlf-scan {:url "https://h/c.php" :param-name "q"
                                :send-fn (fn [_] {:status 200 :headers {} :body ""})})]
      (is (nil? f)))))

(deftest check-deserialization-hint-test
  (testing "serialized markers flagged; benign clean"
    (is (= 1 (count (filter #(re-find #"(?i)Serialized" (str (:title %))) (passive/check-deserialization-hint {:url "https://h/"} {:body "O:8:\"stdClass\":0:{}"})))))
    (is (= 1 (count (filter #(re-find #"(?i)Serialized" (str (:title %))) (passive/check-deserialization-hint {:url "https://h/"} {:body "rO0AB"})))))
    (is (empty? (filter #(re-find #"(?i)Serialized" (str (:title %))) (passive/check-deserialization-hint {:url "https://h/"} {:body "hello world"}))))
    (let [f (first (filter #(= "40072" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "ACED0005"})))]
      (is (some? f))
      (is (= "40072" (:rule-id f)))
      (is (= "CWE-502" (:cwe f))))))

(deftest check-meta-refresh-http-test
  (testing "http refresh flagged; https clean"
    (is (= 1 (count (filter #(re-find #"(?i)Meta refresh" (str (:title %))) (passive/check-meta-refresh-http {:url "https://h/"} {:body "<meta http-equiv=\"refresh\" content=\"0;url=http://example.com/\">"})))))
    (is (empty? (filter #(re-find #"(?i)Meta refresh" (str (:title %))) (passive/check-meta-refresh-http {:url "https://h/"} {:body "<meta http-equiv=\"refresh\" content=\"0;url=https://example.com/\">"}))))
    (let [f (first (filter #(= "40073" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "<meta http-equiv=\"refresh\" content=\"0;url=http://x/\">"})))]
      (is (some? f))
      (is (= "40073" (:rule-id f)))
      (is (= "CWE-319" (:cwe f))))))

(deftest check-content-type-charset-test
  (testing "text charset missing flagged; charset present clean"
    (is (= 1 (count (filter #(re-find #"(?i)charset" (str (:title %))) (passive/check-content-type-charset {:url "https://h/"} {:headers {"Content-Type" "text/html"} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)charset" (str (:title %))) (passive/check-content-type-charset {:url "https://h/"} {:headers {"Content-Type" "text/html; charset=UTF-8"} :body ""}))))
    (is (empty? (filter #(re-find #"(?i)charset" (str (:title %))) (passive/check-content-type-charset {:url "https://h/"} {:headers {"Content-Type" "image/png"} :body ""}))))
    (let [f (first (filter #(= "40074" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {"Content-Type" "text/plain"} :body "x"})))]
      (is (some? f))
      (is (= "40074" (:rule-id f)))
      (is (= "CWE-116" (:cwe f))))))

(deftest check-allow-methods-test
  (testing "TRACE/CONNECT flagged; standard methods clean"
    (is (= 1 (count (filter #(re-find #"(?i)methods" (str (:title %))) (passive/check-allow-methods {:url "https://h/"} {:headers {"Access-Control-Allow-Methods" "GET, POST, TRACE"} :body ""})))))
    (is (= 1 (count (filter #(re-find #"(?i)methods" (str (:title %))) (passive/check-allow-methods {:url "https://h/"} {:headers {"access-control-allow-methods" "GET, CONNECT"} :body ""})))))
    (is (empty? (filter #(re-find #"(?i)methods" (str (:title %))) (passive/check-allow-methods {:url "https://h/"} {:headers {"Access-Control-Allow-Methods" "GET, POST, PUT"} :body ""}))))
    (let [f (first (filter #(= "40075" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {"Access-Control-Allow-Methods" "GET, TRACE"} :body ""})))]
      (is (some? f))
      (is (= "40075" (:rule-id f)))
      (is (= "CWE-16" (:cwe f))))))

(deftest check-server-status-exposure-test
  (testing "status page flagged; normal page clean"
    (is (= 1 (count (filter #(re-find #"(?i)status" (str (:title %))) (passive/check-server-status-exposure {:url "https://h/"} {:body "<h1>Apache Status</h1>"})))))
    (is (empty? (filter #(re-find #"(?i)status" (str (:title %))) (passive/check-server-status-exposure {:url "https://h/"} {:body "<h1>Welcome</h1>"}))))
    (let [f (first (filter #(= "40076" (:rule-id %)) (passive/passive-scan {:url "https://h/server-status"} {:status 200 :headers {} :body "NGINX status"})))]
      (is (some? f))
      (is (= "40076" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-db-backup-exposure-test
  (testing "backup filename flagged; clean body fine"
    (is (= 1 (count (filter #(re-find #"(?i)backup" (str (:title %))) (passive/check-db-backup-exposure {:url "https://h/"} {:body "download db.sql now"})))))
    (is (= 1 (count (filter #(re-find #"(?i)backup" (str (:title %))) (passive/check-db-backup-exposure {:url "https://h/"} {:body "archive.tar.gz"})))))
    (is (empty? (filter #(re-find #"(?i)backup" (str (:title %))) (passive/check-db-backup-exposure {:url "https://h/"} {:body "hello world"}))))
    (let [f (first (filter #(= "40077" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "backup.sql"})))]
      (is (some? f))
      (is (= "40077" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-verbose-error-test
  (testing "path disclosure flagged; generic bodies clean"
    (is (= 1 (count (filter #(re-find #"(?i)verbose" (str (:title %))) (passive/check-verbose-error {:url "https://h/"} {:body "Warning: fopen(/var/www/app.php): failed to open stream"})))))
    (is (= 1 (count (filter #(re-find #"(?i)verbose" (str (:title %))) (passive/check-verbose-error {:url "https://h/"} {:body "Uncaught Error in /home/user/index.php on line 10"})))))
    (is (empty? (filter #(re-find #"(?i)verbose" (str (:title %))) (passive/check-verbose-error {:url "https://h/"} {:body "An error occurred"}))))
    (let [f (first (filter #(= "40078" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 500 :headers {} :body "Notice: x in /etc/passwd"})))]
      (is (some? f))
      (is (= "40078" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-changelog-exposure-test
  (testing "changelog url flagged; other paths clean"
    (is (= 1 (count (filter #(re-find #"(?i)Changelog" (str (:title %))) (passive/check-changelog-exposure {:url "https://h/CHANGELOG.md"} {})))))
    (is (= 1 (count (filter #(re-find #"(?i)Changelog" (str (:title %))) (passive/check-changelog-exposure {:url "https://h/HISTORY.txt"} {})))))
    (is (empty? (passive/check-changelog-exposure {:url "https://h/index.html"} {:status 200 :headers {} :body "ok"})))
    (let [f (first (filter #(= "40079" (:rule-id %)) (passive/passive-scan {:url "https://h/CHANGELOG"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40079" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-swagger-exposure-test
  (testing "swagger markers flagged; clean body fine"
    (is (= 1 (count (filter #(re-find #"(?i)Swagger" (str (:title %))) (passive/check-swagger-exposure {:url "https://h/"} {:body "<div id=\"swagger-ui\"></div>"})))))
    (is (= 1 (count (filter #(re-find #"(?i)Swagger" (str (:title %))) (passive/check-swagger-exposure {:url "https://h/"} {:body "openapi: 3.0.0"})))))
    (is (empty? (filter #(re-find #"(?i)Swagger" (str (:title %))) (passive/check-swagger-exposure {:url "https://h/"} {:body "hello world"}))))
    (let [f (first (filter #(= "40080" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "swaggerJson"})))]
      (is (some? f))
      (is (= "40080" (:rule-id f)))
      (is (= "CWE-200" (:cwe f))))))

(deftest check-old-jquery-test
  (testing "old jquery flagged; modern clean"
    (is (= 1 (count (filter #(re-find #"(?i)jQuery" (str (:title %))) (passive/check-old-jquery {:url "https://h/"} {:body "<script src=\"jquery-1.12.4.min.js\"></script>"})))))
    (is (= 1 (count (filter #(re-find #"(?i)jQuery" (str (:title %))) (passive/check-old-jquery {:url "https://h/"} {:body "jquery-2.2.4"})))))
    (is (empty? (filter #(re-find #"(?i)jQuery" (str (:title %))) (passive/check-old-jquery {:url "https://h/"} {:body "jquery-3.7.1.min.js"}))))
    (let [f (first (filter #(= "40081" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "jquery-1.11.0"})))]
      (is (some? f))
      (is (= "40081" (:rule-id f)))
      (is (= "CWE-1104" (:cwe f))))))

(deftest check-aws-key-in-body-test
  (testing "AWS key flagged with masked evidence; clean body fine"
    (let [fs (passive/check-aws-key-in-body {:url "https://h/"} {:body "key AKIAIOSFODNN7EXAMPLE end"})]
      (is (= 1 (count fs)))
      (is (re-find #"AKIAIOSF" (str (:evidence (first fs))))))
    (is (empty? (passive/check-aws-key-in-body {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40082" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "AKIAIOSFODNN7EXAMPLE"})))]
      (is (some? f))
      (is (= "40082" (:rule-id f)))
      (is (= "CWE-798" (:cwe f))))))

(deftest check-private-key-in-body-test
  (testing "PEM key flagged; clean body fine"
    (is (= 1 (count (passive/check-private-key-in-body {:url "https://h/"} {:body "-----BEGIN PRIVATE KEY----- rest"}))))
    (is (= 1 (count (passive/check-private-key-in-body {:url "https://h/"} {:body "-----BEGIN RSA PRIVATE KEY-----"}))))
    (is (empty? (passive/check-private-key-in-body {:url "https://h/"} {:body "cert here"})))
    (let [f (first (filter #(= "40083" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "-----BEGIN EC PRIVATE KEY-----"})))]
      (is (some? f))
      (is (= "40083" (:rule-id f)))
      (is (= "CWE-798" (:cwe f))))))

(deftest check-jwt-in-body-test
  (testing "jwt-shaped token flagged; plain body fine"
    (let [jwt "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"]
      (is (= 1 (count (passive/check-jwt-in-body {:url "https://h/"} {:body (str "token: " jwt)}))))
      (is (empty? (passive/check-jwt-in-body {:url "https://h/"} {:body "no token here"})))
      (let [f (first (filter #(= "40084" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body jwt})))]
        (is (some? f))
        (is (= "40084" (:rule-id f)))
        (is (= "CWE-200" (:cwe f)))))))

(deftest check-env-leak-test
  (testing ".env line flagged; clean body fine"
    (is (= 1 (count (passive/check-env-leak {:url "https://h/"} {:body "DB_PASSWORD=secret123\nOTHER=1"}))))
    (is (= 1 (count (passive/check-env-leak {:url "https://h/"} {:body "SECRET_KEY=abc123"}))))
    (is (empty? (passive/check-env-leak {:url "https://h/"} {:body "page text"})))
    (let [f (first (filter #(= "40085" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "API_KEY=xyz"})))]
      (is (some? f))
      (is (= "40085" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-graphql-exposure-test
  (testing "graphql markers flagged; clean body fine"
    (is (= 1 (count (filter #(re-find #"(?i)GraphQL" (str (:title %))) (passive/check-graphql-exposure {:url "https://h/"} {:body "graphql endpoint"})))))
    (is (= 1 (count (filter #(re-find #"(?i)GraphQL" (str (:title %))) (passive/check-graphql-exposure {:url "https://h/"} {:body "__typename"})))))
    (is (empty? (passive/check-graphql-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40086" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "introspection enabled"})))]
      (is (some? f))
      (is (= "40086" (:rule-id f)))
      (is (= "CWE-200" (:cwe f))))))

(deftest check-actuator-exposure-test
  (testing "actuator links flagged; clean body fine"
    (is (= 1 (count (passive/check-actuator-exposure {:url "https://h/"} {:body "<a href=\"/actuator\">actuator</a>"}))))
    (is (= 1 (count (passive/check-actuator-exposure {:url "https://h/"} {:body "\"_links\":[]"}))))
    (is (empty? (passive/check-actuator-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40087" (:rule-id %)) (passive/passive-scan {:url "https://h/actuator"} {:status 200 :headers {} :body "/actuator/health"})))]
      (is (some? f))
      (is (= "40087" (:rule-id f)))
      (is (= "CWE-200" (:cwe f))))))

(deftest check-docker-exposure-test
  (testing "docker api markers flagged; clean body fine"
    (is (= 1 (count (passive/check-docker-exposure {:url "https://h/"} {:body "Server: Docker/24.0"}))))
    (is (= 1 (count (passive/check-docker-exposure {:url "https://h/"} {:body "containerd/1.7.0"}))))
    (is (empty? (passive/check-docker-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40088" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Docker/25.0.0"})))]
      (is (some? f))
      (is (= "40088" (:rule-id f)))
      (is (= "CWE-200" (:cwe f))))))

(deftest check-svn-exposure-test
  (testing ".svn path flagged; normal url clean"
    (is (= 1 (count (passive/check-svn-exposure {:url "https://h/.svn/entries"} {}))))
    (is (= 1 (count (passive/check-svn-exposure {:url "https://h/app/.svn/wc.db"} {}))))
    (is (empty? (passive/check-svn-exposure {:url "https://h/index.html"} {:status 200 :headers {} :body "ok"})))
    (let [f (first (filter #(= "40089" (:rule-id %)) (passive/passive-scan {:url "https://h/.svn/entries"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40089" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-git-head-exposure-test
  (testing ".git/HEAD path flagged; normal url clean"
    (is (= 1 (count (passive/check-git-head-exposure {:url "https://h/.git/HEAD"} {}))))
    (is (= 1 (count (passive/check-git-head-exposure {:url "https://h/app/.git/HEAD"} {}))))
    (is (empty? (passive/check-git-head-exposure {:url "https://h/index.html"} {:status 200 :headers {} :body "ok"})))
    (let [f (first (filter #(= "40090" (:rule-id %)) (passive/passive-scan {:url "https://h/.git/HEAD"} {:status 200 :headers {} :body ""})))]
      (is (some? f))
      (is (= "40090" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))



(deftest check-ssh-banner-exposure-test
  (testing "ssh banner flagged; clean body fine"
    (is (= 1 (count (passive/check-ssh-banner-exposure {:url "https://h/"} {:body "SSH-2.0-OpenSSH_8.9"}))))
    (is (= 1 (count (passive/check-ssh-banner-exposure {:url "https://h/"} {:body "SSH-1.5-OpenSSH_7.4"}))))
    (is (empty? (passive/check-ssh-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40092" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "SSH-2.0-OpenSSH_9.3"})))]
      (is (some? f))
      (is (= "40092" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-smtp-banner-exposure-test
  (testing "smtp banner flagged; clean body fine"
    (is (= 1 (count (passive/check-smtp-banner-exposure {:url "https://h/"} {:body "220 mail.example.com ESMTP Postfix"}))))
    (is (= 1 (count (passive/check-smtp-banner-exposure {:url "https://h/"} {:body "220 mx.example.net ESMTP Sendmail"}))))
    (is (empty? (passive/check-smtp-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40093" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "220 mail.example.com ESMTP"})))]
      (is (some? f))
      (is (= "40093" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-ftp-banner-exposure-test
  (testing "ftp banner flagged; clean body fine"
    (is (= 1 (count (passive/check-ftp-banner-exposure {:url "https://h/"} {:body "220-FileZilla FTP Server"}))))
    (is (= 1 (count (passive/check-ftp-banner-exposure {:url "https://h/"} {:body "220 FTP service ready"}))))
    (is (empty? (passive/check-ftp-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40094" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "220 FTP"})))]
      (is (some? f))
      (is (= "40094" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-mysql-banner-exposure-test
  (testing "mysql banner flagged; clean body fine"
    (is (= 1 (count (passive/check-mysql-banner-exposure {:url "https://h/"} {:body "5.7.40-MySQL"}))))
    (is (= 1 (count (passive/check-mysql-banner-exposure {:url "https://h/"} {:body "MySQL 8.0.36"}))))
    (is (empty? (passive/check-mysql-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40095" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "5.7.40-MySQL"})))]
      (is (some? f))
      (is (= "40095" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-pg-banner-exposure-test
  (testing "postgres banner flagged; clean body fine"
    (is (= 1 (count (passive/check-pg-banner-exposure {:url "https://h/"} {:body "PostgreSQL 15.4 on x86_64"}))))
    (is (= 1 (count (passive/check-pg-banner-exposure {:url "https://h/"} {:body "PostgreSQL 9.6"}))))
    (is (empty? (passive/check-pg-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40096" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "PostgreSQL 14.1"})))]
      (is (some? f))
      (is (= "40096" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-redis-banner-exposure-test
  (testing "redis banner flagged; clean body fine"
    (is (= 1 (count (passive/check-redis-banner-exposure {:url "https://h/"} {:body "redis_version:7.2.0"}))))
    (is (= 1 (count (passive/check-redis-banner-exposure {:url "https://h/"} {:body "redis_version"}))))
    (is (empty? (passive/check-redis-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40097" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "redis_version"})))]
      (is (some? f))
      (is (= "40097" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-mongo-banner-exposure-test
  (testing "mongo banner flagged; clean body fine"
    (is (= 1 (count (passive/check-mongo-banner-exposure {:url "https://h/"} {:body "MongoDB server version: 7.0.5"}))))
    (is (= 1 (count (passive/check-mongo-banner-exposure {:url "https://h/"} {:body "MongoDB server version"}))))
    (is (empty? (passive/check-mongo-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40098" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "MongoDB server version: 6.0"})))]
      (is (some? f))
      (is (= "40098" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-es-banner-exposure-test
  (testing "es banner flagged; clean body fine"
    (is (= 1 (count (passive/check-es-banner-exposure {:url "https://h/"} {:body "{\"cluster_name\":\"es-cluster\"}"}))))
    (is (= 1 (count (passive/check-es-banner-exposure {:url "https://h/"} {:body "elasticsearch cluster"}))))
    (is (empty? (passive/check-es-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40099" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "cluster_name"})))]
      (is (some? f))
      (is (= "40099" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-memcached-banner-exposure-test
  (testing "memcached banner flagged; clean body fine"
    (is (= 1 (count (passive/check-memcached-banner-exposure {:url "https://h/"} {:body "memcached"}))))
    (is (= 1 (count (passive/check-memcached-banner-exposure {:url "https://h/"} {:body "Memcached 1.6.19"}))))
    (is (empty? (passive/check-memcached-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40100" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "memcached"})))]
      (is (some? f))
      (is (= "40100" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-tomcat-banner-exposure-test
  (testing "tomcat banner flagged; clean body fine"
    (is (= 1 (count (passive/check-tomcat-banner-exposure {:url "https://h/"} {:body "Apache Tomcat/9.0.90"}))))
    (is (= 1 (count (passive/check-tomcat-banner-exposure {:url "https://h/"} {:body "apache tomcat/10.1.0"}))))
    (is (empty? (passive/check-tomcat-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40101" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Apache Tomcat/8.5.0"})))]
      (is (some? f))
      (is (= "40101" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-nginx-banner-exposure-test
  (testing "nginx banner flagged; clean body fine"
    (is (= 1 (count (passive/check-nginx-banner-exposure {:url "https://h/"} {:body "nginx/1.24.0"}))))
    (is (= 1 (count (passive/check-nginx-banner-exposure {:url "https://h/"} {:body "nginx/1.18.0 (Ubuntu)"}))))
    (is (empty? (passive/check-nginx-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40102" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "nginx/1.20.1"})))]
      (is (some? f))
      (is (= "40102" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-apache-banner-exposure-test
  (testing "apache banner flagged; clean body fine"
    (is (= 1 (count (passive/check-apache-banner-exposure {:url "https://h/"} {:body "Apache/2.4.52 (Ubuntu)"}))))
    (is (= 1 (count (passive/check-apache-banner-exposure {:url "https://h/"} {:body "Apache/2.4.41"}))))
    (is (empty? (passive/check-apache-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40103" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Apache/2.4.49"})))]
      (is (some? f))
      (is (= "40103" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-iis-banner-exposure-test
  (testing "iis banner flagged; clean body fine"
    (is (= 1 (count (passive/check-iis-banner-exposure {:url "https://h/"} {:body "Microsoft-IIS/10.0"}))))
    (is (= 1 (count (passive/check-iis-banner-exposure {:url "https://h/"} {:body "microsoft-iis/8.5"}))))
    (is (empty? (passive/check-iis-banner-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40104" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Microsoft-IIS/7.5"})))]
      (is (some? f))
      (is (= "40104" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-php-version-exposure-test
  (testing "php version flagged; clean body fine"
    (is (= 1 (count (passive/check-php-version-exposure {:url "https://h/"} {:body "PHP Version 8.2.12"}))))
    (is (= 1 (count (passive/check-php-version-exposure {:url "https://h/"} {:body "php version 7.4.33"}))))
    (is (empty? (passive/check-php-version-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40105" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "PHP Version 8.1.0"})))]
      (is (some? f))
      (is (= "40105" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))

(deftest check-sqlite-version-exposure-test
  (testing "sqlite version flagged; clean body fine"
    (is (= 1 (count (passive/check-sqlite-version-exposure {:url "https://h/"} {:body "SQLite version 3.45.0"}))))
    (is (= 1 (count (passive/check-sqlite-version-exposure {:url "https://h/"} {:body "sqlite version 3.40.1"}))))
    (is (empty? (passive/check-sqlite-version-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40106" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "SQLite version 3.43.2"})))]
      (is (some? f))
      (is (= "40106" (:rule-id f)))
      (is (= "CWE-209" (:cwe f))))))


(deftest check-vendor-exposure-test
  (testing "vendor exposed flagged; clean body fine"
    (is (= 1 (count (passive/check-vendor-exposure {:url "https://h/"} {:body "vendor/autoload.php"}))))
    (is (= 1 (count (passive/check-vendor-exposure {:url "https://h/"} {:body "vendor/guzzlehttp"}))))
    (is (empty? (passive/check-vendor-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40108" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vendor/"})))]
      (is (some? f))
      (is (= "40108" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))










(deftest check-sensitive-file-exposure-test
  (testing "sensitive files flagged; clean body fine"
    (is (= 1 (count (passive/check-sensitive-file-exposure {:url "https://h/"} {:body "package.json"}))))
    (is (= 1 (count (passive/check-sensitive-file-exposure {:url "https://h/"} {:body "composer.json"}))))
    (is (= 1 (count (passive/check-sensitive-file-exposure {:url "https://h/"} {:body ".htaccess"}))))
    (is (empty? (passive/check-sensitive-file-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40117" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "package.json"})))]
      (is (some? f))
      (is (= "40117" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-wpconfig-exposure-test
  (testing "wp-config.php flagged; clean body fine"
    (is (= 1 (count (passive/check-wpconfig-exposure {:url "https://h/"} {:body "wp-config.php"}))))
    (is (= 1 (count (passive/check-wpconfig-exposure {:url "https://h/"} {:body "/wp-config.php"}))))
    (is (empty? (passive/check-wpconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40118" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "wp-config.php"})))]
      (is (some? f))
      (is (= "40118" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-webconfig-exposure-test
  (testing "web.config flagged; clean body fine"
    (is (= 1 (count (passive/check-webconfig-exposure {:url "https://h/"} {:body "web.config"}))))
    (is (= 1 (count (passive/check-webconfig-exposure {:url "https://h/"} {:body "/web.config"}))))
    (is (empty? (passive/check-webconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40119" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "web.config"})))]
      (is (some? f))
      (is (= "40119" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-yarnlock-exposure-test
  (testing "yarn.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-yarnlock-exposure {:url "https://h/"} {:body "yarn.lock"}))))
    (is (= 1 (count (passive/check-yarnlock-exposure {:url "https://h/"} {:body "/yarn.lock"}))))
    (is (empty? (passive/check-yarnlock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40120" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "yarn.lock"})))]
      (is (some? f))
      (is (= "40120" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gomod-exposure-test
  (testing "go.mod flagged; clean body fine"
    (is (= 1 (count (passive/check-gomod-exposure {:url "https://h/"} {:body "go.mod"}))))
    (is (= 1 (count (passive/check-gomod-exposure {:url "https://h/"} {:body "/go.mod"}))))
    (is (empty? (passive/check-gomod-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40121" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "go.mod"})))]
      (is (some? f))
      (is (= "40121" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-dockerfile-exposure-test
  (testing "Dockerfile flagged; clean body fine"
    (is (= 1 (count (passive/check-dockerfile-exposure {:url "https://h/"} {:body "Dockerfile"}))))
    (is (= 1 (count (passive/check-dockerfile-exposure {:url "https://h/"} {:body "/Dockerfile"}))))
    (is (empty? (passive/check-dockerfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40122" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Dockerfile"})))]
      (is (some? f))
      (is (= "40122" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-compose-exposure-test
  (testing "docker-compose flagged; clean body fine"
    (is (= 1 (count (passive/check-compose-exposure {:url "https://h/"} {:body "docker-compose.yml"}))))
    (is (= 1 (count (passive/check-compose-exposure {:url "https://h/"} {:body "docker-compose.yaml"}))))
    (is (empty? (passive/check-compose-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40123" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "docker-compose.yml"})))]
      (is (some? f))
      (is (= "40123" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-npmrc-exposure-test
  (testing ".npmrc flagged; clean body fine"
    (is (= 1 (count (passive/check-npmrc-exposure {:url "https://h/"} {:body ".npmrc"}))))
    (is (= 1 (count (passive/check-npmrc-exposure {:url "https://h/"} {:body "/.npmrc"}))))
    (is (empty? (passive/check-npmrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40124" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".npmrc"})))]
      (is (some? f))
      (is (= "40124" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-cargotoml-exposure-test
  (testing "Cargo.toml flagged; clean body fine"
    (is (= 1 (count (passive/check-cargotoml-exposure {:url "https://h/"} {:body "Cargo.toml"}))))
    (is (= 1 (count (passive/check-cargotoml-exposure {:url "https://h/"} {:body "/Cargo.toml"}))))
    (is (empty? (passive/check-cargotoml-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40125" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Cargo.toml"})))]
      (is (some? f))
      (is (= "40125" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-brewfile-exposure-test
  (testing "Brewfile flagged; clean body fine"
    (is (= 1 (count (passive/check-brewfile-exposure {:url "https://h/"} {:body "Brewfile"}))))
    (is (= 1 (count (passive/check-brewfile-exposure {:url "https://h/"} {:body "/Brewfile"}))))
    (is (empty? (passive/check-brewfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40126" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Brewfile"})))]
      (is (some? f))
      (is (= "40126" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pipfilelock-exposure-test
  (testing "Pipfile.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-pipfilelock-exposure {:url "https://h/"} {:body "Pipfile.lock"}))))
    (is (= 1 (count (passive/check-pipfilelock-exposure {:url "https://h/"} {:body "/Pipfile.lock"}))))
    (is (empty? (passive/check-pipfilelock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40127" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Pipfile.lock"})))]
      (is (some? f))
      (is (= "40127" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-mixlock-exposure-test
  (testing "mix.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-mixlock-exposure {:url "https://h/"} {:body "mix.lock"}))))
    (is (= 1 (count (passive/check-mixlock-exposure {:url "https://h/"} {:body "/mix.lock"}))))
    (is (empty? (passive/check-mixlock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40128" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "mix.lock"})))]
      (is (some? f))
      (is (= "40128" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gradlelock-exposure-test
  (testing "gradle.lockfile flagged; clean body fine"
    (is (= 1 (count (passive/check-gradlelock-exposure {:url "https://h/"} {:body "gradle.lockfile"}))))
    (is (= 1 (count (passive/check-gradlelock-exposure {:url "https://h/"} {:body "/gradle.lockfile"}))))
    (is (empty? (passive/check-gradlelock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40129" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gradle.lockfile"})))]
      (is (some? f))
      (is (= "40129" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-cargolock-exposure-test
  (testing "Cargo.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-cargolock-exposure {:url "https://h/"} {:body "Cargo.lock"}))))
    (is (= 1 (count (passive/check-cargolock-exposure {:url "https://h/"} {:body "/Cargo.lock"}))))
    (is (empty? (passive/check-cargolock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40130" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Cargo.lock"})))]
      (is (some? f))
      (is (= "40130" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-packagelock-exposure-test
  (testing "package-lock.json flagged; clean body fine"
    (is (= 1 (count (passive/check-packagelock-exposure {:url "https://h/"} {:body "package-lock.json"}))))
    (is (= 1 (count (passive/check-packagelock-exposure {:url "https://h/"} {:body "/package-lock.json"}))))
    (is (empty? (passive/check-packagelock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40131" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "package-lock.json"})))]
      (is (some? f))
      (is (= "40131" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-poetrylock-exposure-test
  (testing "poetry.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-poetrylock-exposure {:url "https://h/"} {:body "poetry.lock"}))))
    (is (= 1 (count (passive/check-poetrylock-exposure {:url "https://h/"} {:body "/poetry.lock"}))))
    (is (empty? (passive/check-poetrylock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40132" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "poetry.lock"})))]
      (is (some? f))
      (is (= "40132" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-uvlock-exposure-test
  (testing "uv.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-uvlock-exposure {:url "https://h/"} {:body "uv.lock"}))))
    (is (= 1 (count (passive/check-uvlock-exposure {:url "https://h/"} {:body "/uv.lock"}))))
    (is (empty? (passive/check-uvlock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40133" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "uv.lock"})))]
      (is (some? f))
      (is (= "40133" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gosum-exposure-test
  (testing "go.sum flagged; clean body fine"
    (is (= 1 (count (passive/check-gosum-exposure {:url "https://h/"} {:body "go.sum"}))))
    (is (= 1 (count (passive/check-gosum-exposure {:url "https://h/"} {:body "/go.sum"}))))
    (is (empty? (passive/check-gosum-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40134" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "go.sum"})))]
      (is (some? f))
      (is (= "40134" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-denolock-exposure-test
  (testing "deno.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-denolock-exposure {:url "https://h/"} {:body "deno.lock"}))))
    (is (= 1 (count (passive/check-denolock-exposure {:url "https://h/"} {:body "/deno.lock"}))))
    (is (empty? (passive/check-denolock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40135" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "deno.lock"})))]
      (is (some? f))
      (is (= "40135" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-bunlockb-exposure-test
  (testing "bun.lockb flagged; clean body fine"
    (is (= 1 (count (passive/check-bunlockb-exposure {:url "https://h/"} {:body "bun.lockb"}))))
    (is (= 1 (count (passive/check-bunlockb-exposure {:url "https://h/"} {:body "/bun.lockb"}))))
    (is (empty? (passive/check-bunlockb-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40136" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "bun.lockb"})))]
      (is (some? f))
      (is (= "40136" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-bunlock-exposure-test
  (testing "bun.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-bunlock-exposure {:url "https://h/"} {:body "bun.lock"}))))
    (is (= 1 (count (passive/check-bunlock-exposure {:url "https://h/"} {:body "/bun.lock"}))))
    (is (empty? (passive/check-bunlock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40137" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "bun.lock"})))]
      (is (some? f))
      (is (= "40137" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pnplock-exposure-test
  (testing "pnpm-lock.yaml flagged; clean body fine"
    (is (= 1 (count (passive/check-pnplock-exposure {:url "https://h/"} {:body "pnpm-lock.yaml"}))))
    (is (= 1 (count (passive/check-pnplock-exposure {:url "https://h/"} {:body "/pnpm-lock.yaml"}))))
    (is (empty? (passive/check-pnplock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40138" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pnpm-lock.yaml"})))]
      (is (some? f))
      (is (= "40138" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-flakelock-exposure-test
  (testing "flake.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-flakelock-exposure {:url "https://h/"} {:body "flake.lock"}))))
    (is (= 1 (count (passive/check-flakelock-exposure {:url "https://h/"} {:body "/flake.lock"}))))
    (is (empty? (passive/check-flakelock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40139" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "flake.lock"})))]
      (is (some? f))
      (is (= "40139" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-composerlock-exposure-test
  (testing "composer.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-composerlock-exposure {:url "https://h/"} {:body "composer.lock"}))))
    (is (= 1 (count (passive/check-composerlock-exposure {:url "https://h/"} {:body "/composer.lock"}))))
    (is (empty? (passive/check-composerlock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40140" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "composer.lock"})))]
      (is (some? f))
      (is (= "40140" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gemfilelock-exposure-test
  (testing "Gemfile.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-gemfilelock-exposure {:url "https://h/"} {:body "Gemfile.lock"}))))
    (is (= 1 (count (passive/check-gemfilelock-exposure {:url "https://h/"} {:body "/Gemfile.lock"}))))
    (is (empty? (passive/check-gemfilelock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40141" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Gemfile.lock"})))]
      (is (some? f))
      (is (= "40141" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pyproject-exposure-test
  (testing "pyproject.toml flagged; clean body fine"
    (is (= 1 (count (passive/check-pyproject-exposure {:url "https://h/"} {:body "pyproject.toml"}))))
    (is (= 1 (count (passive/check-pyproject-exposure {:url "https://h/"} {:body "/pyproject.toml"}))))
    (is (empty? (passive/check-pyproject-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40142" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pyproject.toml"})))]
      (is (some? f))
      (is (= "40142" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-packagejson-exposure-test
  (testing "package.json flagged; clean body fine"
    (is (= 1 (count (passive/check-packagejson-exposure {:url "https://h/"} {:body "package.json"}))))
    (is (= 1 (count (passive/check-packagejson-exposure {:url "https://h/"} {:body "/package.json"}))))
    (is (empty? (passive/check-packagejson-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40143" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "package.json"})))]
      (is (some? f))
      (is (= "40143" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-composerjson-exposure-test
  (testing "composer.json flagged; clean body fine"
    (is (= 1 (count (passive/check-composerjson-exposure {:url "https://h/"} {:body "composer.json"}))))
    (is (= 1 (count (passive/check-composerjson-exposure {:url "https://h/"} {:body "/composer.json"}))))
    (is (empty? (passive/check-composerjson-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40144" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "composer.json"})))]
      (is (some? f))
      (is (= "40144" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pnpmwork-exposure-test
  (testing "pnpm-workspace.yaml flagged; clean body fine"
    (is (= 1 (count (passive/check-pnpmwork-exposure {:url "https://h/"} {:body "pnpm-workspace.yaml"}))))
    (is (= 1 (count (passive/check-pnpmwork-exposure {:url "https://h/"} {:body "/pnpm-workspace.yaml"}))))
    (is (empty? (passive/check-pnpmwork-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40145" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pnpm-workspace.yaml"})))]
      (is (some? f))
      (is (= "40145" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-denojson-exposure-test
  (testing "deno.json flagged; clean body fine"
    (is (= 1 (count (passive/check-denojson-exposure {:url "https://h/"} {:body "deno.json"}))))
    (is (= 1 (count (passive/check-denojson-exposure {:url "https://h/"} {:body "/deno.json"}))))
    (is (empty? (passive/check-denojson-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40146" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "deno.json"})))]
      (is (some? f))
      (is (= "40146" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-reqtxt-exposure-test
  (testing "requirements.txt flagged; clean body fine"
    (is (= 1 (count (passive/check-reqtxt-exposure {:url "https://h/"} {:body "requirements.txt"}))))
    (is (= 1 (count (passive/check-reqtxt-exposure {:url "https://h/"} {:body "/requirements.txt"}))))
    (is (empty? (passive/check-reqtxt-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40147" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "requirements.txt"})))]
      (is (some? f))
      (is (= "40147" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-setuppy-exposure-test
  (testing "setup.py flagged; clean body fine"
    (is (= 1 (count (passive/check-setuppy-exposure {:url "https://h/"} {:body "setup.py"}))))
    (is (= 1 (count (passive/check-setuppy-exposure {:url "https://h/"} {:body "/setup.py"}))))
    (is (empty? (passive/check-setuppy-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40148" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "setup.py"})))]
      (is (some? f))
      (is (= "40148" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-viteconfig-exposure-test
  (testing "vite.config.js flagged; clean body fine"
    (is (= 1 (count (passive/check-viteconfig-exposure {:url "https://h/"} {:body "vite.config.js"}))))
    (is (= 1 (count (passive/check-viteconfig-exposure {:url "https://h/"} {:body "/vite.config.js"}))))
    (is (empty? (passive/check-viteconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40149" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vite.config.js"})))]
      (is (some? f))
      (is (= "40149" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-tsconfig-exposure-test
  (testing "tsconfig.json flagged; clean body fine"
    (is (= 1 (count (passive/check-tsconfig-exposure {:url "https://h/"} {:body "tsconfig.json"}))))
    (is (= 1 (count (passive/check-tsconfig-exposure {:url "https://h/"} {:body "/tsconfig.json"}))))
    (is (empty? (passive/check-tsconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40150" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "tsconfig.json"})))]
      (is (some? f))
      (is (= "40150" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-nextconfig-exposure-test
  (testing "next.config.js flagged; clean body fine"
    (is (= 1 (count (passive/check-nextconfig-exposure {:url "https://h/"} {:body "next.config.js"}))))
    (is (= 1 (count (passive/check-nextconfig-exposure {:url "https://h/"} {:body "/next.config.js"}))))
    (is (empty? (passive/check-nextconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40151" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "next.config.js"})))]
      (is (some? f))
      (is (= "40151" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-webpackconfig-exposure-test
  (testing "webpack.config.js flagged; clean body fine"
    (is (= 1 (count (passive/check-webpackconfig-exposure {:url "https://h/"} {:body "webpack.config.js"}))))
    (is (= 1 (count (passive/check-webpackconfig-exposure {:url "https://h/"} {:body "/webpack.config.js"}))))
    (is (empty? (passive/check-webpackconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40152" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "webpack.config.js"})))]
      (is (some? f))
      (is (= "40152" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-esbuildconfig-exposure-test
  (testing "esbuild.config.js flagged; clean body fine"
    (is (= 1 (count (passive/check-esbuildconfig-exposure {:url "https://h/"} {:body "esbuild.config.js"}))))
    (is (= 1 (count (passive/check-esbuildconfig-exposure {:url "https://h/"} {:body "/esbuild.config.js"}))))
    (is (empty? (passive/check-esbuildconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40153" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "esbuild.config.js"})))]
      (is (some? f))
      (is (= "40153" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-rollupconfig-exposure-test
  (testing "rollup.config.js flagged; clean body fine"
    (is (= 1 (count (passive/check-rollupconfig-exposure {:url "https://h/"} {:body "rollup.config.js"}))))
    (is (= 1 (count (passive/check-rollupconfig-exposure {:url "https://h/"} {:body "/rollup.config.js"}))))
    (is (empty? (passive/check-rollupconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40154" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "rollup.config.js"})))]
      (is (some? f))
      (is (= "40154" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-babelrc-exposure-test
  (testing ".babelrc flagged; clean body fine"
    (is (= 1 (count (passive/check-babelrc-exposure {:url "https://h/"} {:body ".babelrc"}))))
    (is (= 1 (count (passive/check-babelrc-exposure {:url "https://h/"} {:body "/.babelrc"}))))
    (is (empty? (passive/check-babelrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40155" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".babelrc"})))]
      (is (some? f))
      (is (= "40155" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-jestconfig-exposure-test
  (testing "jest.config.js flagged; clean body fine"
    (is (= 1 (count (passive/check-jestconfig-exposure {:url "https://h/"} {:body "jest.config.js"}))))
    (is (= 1 (count (passive/check-jestconfig-exposure {:url "https://h/"} {:body "/jest.config.js"}))))
    (is (empty? (passive/check-jestconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40156" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "jest.config.js"})))]
      (is (some? f))
      (is (= "40156" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vitestconfig-exposure-test
  (testing "vitest.config.ts flagged; clean body fine"
    (is (= 1 (count (passive/check-vitestconfig-exposure {:url "https://h/"} {:body "vitest.config.ts"}))))
    (is (= 1 (count (passive/check-vitestconfig-exposure {:url "https://h/"} {:body "/vitest.config.ts"}))))
    (is (empty? (passive/check-vitestconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40157" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vitest.config.ts"})))]
      (is (some? f))
      (is (= "40157" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-cypressconfig-exposure-test
  (testing "cypress.config.ts flagged; clean body fine"
    (is (= 1 (count (passive/check-cypressconfig-exposure {:url "https://h/"} {:body "cypress.config.ts"}))))
    (is (= 1 (count (passive/check-cypressconfig-exposure {:url "https://h/"} {:body "/cypress.config.ts"}))))
    (is (empty? (passive/check-cypressconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40158" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "cypress.config.ts"})))]
      (is (some? f))
      (is (= "40158" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-playwrightconfig-exposure-test
  (testing "playwright.config.ts flagged; clean body fine"
    (is (= 1 (count (passive/check-playwrightconfig-exposure {:url "https://h/"} {:body "playwright.config.ts"}))))
    (is (= 1 (count (passive/check-playwrightconfig-exposure {:url "https://h/"} {:body "/playwright.config.ts"}))))
    (is (empty? (passive/check-playwrightconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40159" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "playwright.config.ts"})))]
      (is (some? f))
      (is (= "40159" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-angjson-exposure-test
  (testing "angular.json flagged; clean body fine"
    (is (= 1 (count (passive/check-angjson-exposure {:url "https://h/"} {:body "angular.json"}))))
    (is (= 1 (count (passive/check-angjson-exposure {:url "https://h/"} {:body "/angular.json"}))))
    (is (empty? (passive/check-angjson-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40160" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "angular.json"})))]
      (is (some? f))
      (is (= "40160" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-eslintrc-exposure-test
  (testing ".eslintrc flagged; clean body fine"
    (is (= 1 (count (passive/check-eslintrc-exposure {:url "https://h/"} {:body ".eslintrc"}))))
    (is (= 1 (count (passive/check-eslintrc-exposure {:url "https://h/"} {:body "/.eslintrc"}))))
    (is (empty? (passive/check-eslintrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40161" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".eslintrc"})))]
      (is (some? f))
      (is (= "40161" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-prettierrc-exposure-test
  (testing ".prettierrc flagged; clean body fine"
    (is (= 1 (count (passive/check-prettierrc-exposure {:url "https://h/"} {:body ".prettierrc"}))))
    (is (= 1 (count (passive/check-prettierrc-exposure {:url "https://h/"} {:body "/.prettierrc"}))))
    (is (empty? (passive/check-prettierrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40162" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".prettierrc"})))]
      (is (some? f))
      (is (= "40162" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-nestcli-exposure-test
  (testing "nest-cli.json flagged; clean body fine"
    (is (= 1 (count (passive/check-nestcli-exposure {:url "https://h/"} {:body "nest-cli.json"}))))
    (is (= 1 (count (passive/check-nestcli-exposure {:url "https://h/"} {:body "/nest-cli.json"}))))
    (is (empty? (passive/check-nestcli-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40163" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "nest-cli.json"})))]
      (is (some? f))
      (is (= "40163" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-nvmrc-exposure-test
  (testing ".nvmrc flagged; clean body fine"
    (is (= 1 (count (passive/check-nvmrc-exposure {:url "https://h/"} {:body ".nvmrc"}))))
    (is (= 1 (count (passive/check-nvmrc-exposure {:url "https://h/"} {:body "/.nvmrc"}))))
    (is (empty? (passive/check-nvmrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40164" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".nvmrc"})))]
      (is (some? f))
      (is (= "40164" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-editorconfig-exposure-test
  (testing ".editorconfig flagged; clean body fine"
    (is (= 1 (count (passive/check-editorconfig-exposure {:url "https://h/"} {:body ".editorconfig"}))))
    (is (= 1 (count (passive/check-editorconfig-exposure {:url "https://h/"} {:body "/.editorconfig"}))))
    (is (empty? (passive/check-editorconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40165" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".editorconfig"})))]
      (is (some? f))
      (is (= "40165" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-tsbuildinfo-exposure-test
  (testing "tsconfig.tsbuildinfo flagged; clean body fine"
    (is (= 1 (count (passive/check-tsbuildinfo-exposure {:url "https://h/"} {:body "tsconfig.tsbuildinfo"}))))
    (is (= 1 (count (passive/check-tsbuildinfo-exposure {:url "https://h/"} {:body "/tsconfig.tsbuildinfo"}))))
    (is (empty? (passive/check-tsbuildinfo-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40166" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "tsconfig.tsbuildinfo"})))]
      (is (some? f))
      (is (= "40166" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-stylelintrc-exposure-test
  (testing ".stylelintrc flagged; clean body fine"
    (is (= 1 (count (passive/check-stylelintrc-exposure {:url "https://h/"} {:body ".stylelintrc"}))))
    (is (= 1 (count (passive/check-stylelintrc-exposure {:url "https://h/"} {:body "/.stylelintrc"}))))
    (is (empty? (passive/check-stylelintrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40167" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".stylelintrc"})))]
      (is (some? f))
      (is (= "40167" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gulpfile-exposure-test
  (testing "gulpfile.js flagged; clean body fine"
    (is (= 1 (count (passive/check-gulpfile-exposure {:url "https://h/"} {:body "gulpfile.js"}))))
    (is (= 1 (count (passive/check-gulpfile-exposure {:url "https://h/"} {:body "/gulpfile.js"}))))
    (is (empty? (passive/check-gulpfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40168" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gulpfile.js"})))]
      (is (some? f))
      (is (= "40168" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gruntfile-exposure-test
  (testing "Gruntfile.js flagged; clean body fine"
    (is (= 1 (count (passive/check-gruntfile-exposure {:url "https://h/"} {:body "Gruntfile.js"}))))
    (is (= 1 (count (passive/check-gruntfile-exposure {:url "https://h/"} {:body "/Gruntfile.js"}))))
    (is (empty? (passive/check-gruntfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40169" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Gruntfile.js"})))]
      (is (some? f))
      (is (= "40169" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-babelrcjs-exposure-test
  (testing ".babelrc.js flagged; clean body fine"
    (is (= 1 (count (passive/check-babelrcjs-exposure {:url "https://h/"} {:body ".babelrc.js"}))))
    (is (= 1 (count (passive/check-babelrcjs-exposure {:url "https://h/"} {:body "/.babelrc.js"}))))
    (is (empty? (passive/check-babelrcjs-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40170" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".babelrc.js"})))]
      (is (some? f))
      (is (= "40170" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-travisyml-exposure-test
  (testing ".travis.yml flagged; clean body fine"
    (is (= 1 (count (passive/check-travisyml-exposure {:url "https://h/"} {:body ".travis.yml"}))))
    (is (= 1 (count (passive/check-travisyml-exposure {:url "https://h/"} {:body "/.travis.yml"}))))
    (is (empty? (passive/check-travisyml-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40171" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".travis.yml"})))]
      (is (some? f))
      (is (= "40171" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-circleci-exposure-test
  (testing ".circleci flagged; clean body fine"
    (is (= 1 (count (passive/check-circleci-exposure {:url "https://h/"} {:body ".circleci"}))))
    (is (= 1 (count (passive/check-circleci-exposure {:url "https://h/"} {:body "/.circleci"}))))
    (is (empty? (passive/check-circleci-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40172" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".circleci"})))]
      (is (some? f))
      (is (= "40172" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-browserslistrc-exposure-test
  (testing ".browserslistrc flagged; clean body fine"
    (is (= 1 (count (passive/check-browserslistrc-exposure {:url "https://h/"} {:body ".browserslistrc"}))))
    (is (= 1 (count (passive/check-browserslistrc-exposure {:url "https://h/"} {:body "/.browserslistrc"}))))
    (is (empty? (passive/check-browserslistrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40173" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".browserslistrc"})))]
      (is (some? f))
      (is (= "40173" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-tailwindconfig-exposure-test
  (testing "tailwind.config.js flagged; clean body fine"
    (is (= 1 (count (passive/check-tailwindconfig-exposure {:url "https://h/"} {:body "tailwind.config.js"}))))
    (is (= 1 (count (passive/check-tailwindconfig-exposure {:url "https://h/"} {:body "/tailwind.config.js"}))))
    (is (empty? (passive/check-tailwindconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40174" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "tailwind.config.js"})))]
      (is (some? f))
      (is (= "40174" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-huskyrc-exposure-test
  (testing ".huskyrc flagged; clean body fine"
    (is (= 1 (count (passive/check-huskyrc-exposure {:url "https://h/"} {:body ".huskyrc"}))))
    (is (= 1 (count (passive/check-huskyrc-exposure {:url "https://h/"} {:body "/.huskyrc"}))))
    (is (empty? (passive/check-huskyrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40175" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".huskyrc"})))]
      (is (some? f))
      (is (= "40175" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-sapperconfig-exposure-test
  (testing "sapper.config.js flagged; clean body fine"
    (is (= 1 (count (passive/check-sapperconfig-exposure {:url "https://h/"} {:body "sapper.config.js"}))))
    (is (= 1 (count (passive/check-sapperconfig-exposure {:url "https://h/"} {:body "/sapper.config.js"}))))
    (is (empty? (passive/check-sapperconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40176" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "sapper.config.js"})))]
      (is (some? f))
      (is (= "40176" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-sasslintrc-exposure-test
  (testing ".sasslintrc flagged; clean body fine"
    (is (= 1 (count (passive/check-sasslintrc-exposure {:url "https://h/"} {:body ".sasslintrc"}))))
    (is (= 1 (count (passive/check-sasslintrc-exposure {:url "https://h/"} {:body "/.sasslintrc"}))))
    (is (empty? (passive/check-sasslintrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40177" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".sasslintrc"})))]
      (is (some? f))
      (is (= "40177" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-codeclimate-exposure-test
  (testing ".codeclimate.yml flagged; clean body fine"
    (is (= 1 (count (passive/check-codeclimate-exposure {:url "https://h/"} {:body ".codeclimate.yml"}))))
    (is (= 1 (count (passive/check-codeclimate-exposure {:url "https://h/"} {:body "/.codeclimate.yml"}))))
    (is (empty? (passive/check-codeclimate-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40178" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".codeclimate.yml"})))]
      (is (some? f))
      (is (= "40178" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gatsbyconfig-exposure-test
  (testing "gatsby-config.js flagged; clean body fine"
    (is (= 1 (count (passive/check-gatsbyconfig-exposure {:url "https://h/"} {:body "gatsby-config.js"}))))
    (is (= 1 (count (passive/check-gatsbyconfig-exposure {:url "https://h/"} {:body "/gatsby-config.js"}))))
    (is (empty? (passive/check-gatsbyconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40179" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gatsby-config.js"})))]
      (is (some? f))
      (is (= "40179" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-remarkrc-exposure-test
  (testing ".remarkrc flagged; clean body fine"
    (is (= 1 (count (passive/check-remarkrc-exposure {:url "https://h/"} {:body ".remarkrc"}))))
    (is (= 1 (count (passive/check-remarkrc-exposure {:url "https://h/"} {:body "/.remarkrc"}))))
    (is (empty? (passive/check-remarkrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40180" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".remarkrc"})))]
      (is (some? f))
      (is (= "40180" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-embercli-exposure-test
  (testing ".ember-cli flagged; clean body fine"
    (is (= 1 (count (passive/check-embercli-exposure {:url "https://h/"} {:body ".ember-cli"}))))
    (is (= 1 (count (passive/check-embercli-exposure {:url "https://h/"} {:body "/.ember-cli"}))))
    (is (empty? (passive/check-embercli-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40181" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".ember-cli"})))]
      (is (some? f))
      (is (= "40181" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-bowerrc-exposure-test
  (testing ".bowerrc flagged; clean body fine"
    (is (= 1 (count (passive/check-bowerrc-exposure {:url "https://h/"} {:body ".bowerrc"}))))
    (is (= 1 (count (passive/check-bowerrc-exposure {:url "https://h/"} {:body "/.bowerrc"}))))
    (is (empty? (passive/check-bowerrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40182" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".bowerrc"})))]
      (is (some? f))
      (is (= "40182" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-eslintignore-exposure-test
  (testing ".eslintignore flagged; clean body fine"
    (is (= 1 (count (passive/check-eslintignore-exposure {:url "https://h/"} {:body ".eslintignore"}))))
    (is (= 1 (count (passive/check-eslintignore-exposure {:url "https://h/"} {:body "/.eslintignore"}))))
    (is (empty? (passive/check-eslintignore-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40183" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".eslintignore"})))]
      (is (some? f))
      (is (= "40183" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-prettierignore-exposure-test
  (testing ".prettierignore flagged; clean body fine"
    (is (= 1 (count (passive/check-prettierignore-exposure {:url "https://h/"} {:body ".prettierignore"}))))
    (is (= 1 (count (passive/check-prettierignore-exposure {:url "https://h/"} {:body "/.prettierignore"}))))
    (is (empty? (passive/check-prettierignore-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40184" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".prettierignore"})))]
      (is (some? f))
      (is (= "40184" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gitattributes-exposure-test
  (testing ".gitattributes flagged; clean body fine"
    (is (= 1 (count (passive/check-gitattributes-exposure {:url "https://h/"} {:body ".gitattributes"}))))
    (is (= 1 (count (passive/check-gitattributes-exposure {:url "https://h/"} {:body "/.gitattributes"}))))
    (is (empty? (passive/check-gitattributes-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40185" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".gitattributes"})))]
      (is (some? f))
      (is (= "40185" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gitmodules-exposure-test
  (testing ".gitmodules flagged; clean body fine"
    (is (= 1 (count (passive/check-gitmodules-exposure {:url "https://h/"} {:body ".gitmodules"}))))
    (is (= 1 (count (passive/check-gitmodules-exposure {:url "https://h/"} {:body "/.gitmodules"}))))
    (is (empty? (passive/check-gitmodules-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40186" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".gitmodules"})))]
      (is (some? f))
      (is (= "40186" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gitkeep-exposure-test
  (testing ".gitkeep flagged; clean body fine"
    (is (= 1 (count (passive/check-gitkeep-exposure {:url "https://h/"} {:body ".gitkeep"}))))
    (is (= 1 (count (passive/check-gitkeep-exposure {:url "https://h/"} {:body "/.gitkeep"}))))
    (is (empty? (passive/check-gitkeep-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40187" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".gitkeep"})))]
      (is (some? f))
      (is (= "40187" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-hgignore-exposure-test
  (testing ".hgignore flagged; clean body fine"
    (is (= 1 (count (passive/check-hgignore-exposure {:url "https://h/"} {:body ".hgignore"}))))
    (is (= 1 (count (passive/check-hgignore-exposure {:url "https://h/"} {:body "/.hgignore"}))))
    (is (empty? (passive/check-hgignore-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40188" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".hgignore"})))]
      (is (some? f))
      (is (= "40188" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-bzrignore-exposure-test
  (testing ".bzrignore flagged; clean body fine"
    (is (= 1 (count (passive/check-bzrignore-exposure {:url "https://h/"} {:body ".bzrignore"}))))
    (is (= 1 (count (passive/check-bzrignore-exposure {:url "https://h/"} {:body "/.bzrignore"}))))
    (is (empty? (passive/check-bzrignore-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40189" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".bzrignore"})))]
      (is (some? f))
      (is (= "40189" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-svnignore-exposure-test
  (testing ".svnignore flagged; clean body fine"
    (is (= 1 (count (passive/check-svnignore-exposure {:url "https://h/"} {:body ".svnignore"}))))
    (is (= 1 (count (passive/check-svnignore-exposure {:url "https://h/"} {:body "/.svnignore"}))))
    (is (empty? (passive/check-svnignore-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40190" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".svnignore"})))]
      (is (some? f))
      (is (= "40190" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-npmignore-exposure-test
  (testing ".npmignore flagged; clean body fine"
    (is (= 1 (count (passive/check-npmignore-exposure {:url "https://h/"} {:body ".npmignore"}))))
    (is (= 1 (count (passive/check-npmignore-exposure {:url "https://h/"} {:body "/.npmignore"}))))
    (is (empty? (passive/check-npmignore-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40191" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".npmignore"})))]
      (is (some? f))
      (is (= "40191" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pylintrc-exposure-test
  (testing ".pylintrc flagged; clean body fine"
    (is (= 1 (count (passive/check-pylintrc-exposure {:url "https://h/"} {:body ".pylintrc"}))))
    (is (= 1 (count (passive/check-pylintrc-exposure {:url "https://h/"} {:body "/.pylintrc"}))))
    (is (empty? (passive/check-pylintrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40192" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".pylintrc"})))]
      (is (some? f))
      (is (= "40192" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-flake8-exposure-test
  (testing ".flake8 flagged; clean body fine"
    (is (= 1 (count (passive/check-flake8-exposure {:url "https://h/"} {:body ".flake8"}))))
    (is (= 1 (count (passive/check-flake8-exposure {:url "https://h/"} {:body "/.flake8"}))))
    (is (empty? (passive/check-flake8-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40193" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".flake8"})))]
      (is (some? f))
      (is (= "40193" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-coveragerc-exposure-test
  (testing ".coveragerc flagged; clean body fine"
    (is (= 1 (count (passive/check-coveragerc-exposure {:url "https://h/"} {:body ".coveragerc"}))))
    (is (= 1 (count (passive/check-coveragerc-exposure {:url "https://h/"} {:body "/.coveragerc"}))))
    (is (empty? (passive/check-coveragerc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40194" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".coveragerc"})))]
      (is (some? f))
      (is (= "40194" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pep8-exposure-test
  (testing ".pep8 flagged; clean body fine"
    (is (= 1 (count (passive/check-pep8-exposure {:url "https://h/"} {:body ".pep8"}))))
    (is (= 1 (count (passive/check-pep8-exposure {:url "https://h/"} {:body "/.pep8"}))))
    (is (empty? (passive/check-pep8-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40195" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".pep8"})))]
      (is (some? f))
      (is (= "40195" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-setupcfg-exposure-test
  (testing "setup.cfg flagged; clean body fine"
    (is (= 1 (count (passive/check-setupcfg-exposure {:url "https://h/"} {:body "setup.cfg"}))))
    (is (= 1 (count (passive/check-setupcfg-exposure {:url "https://h/"} {:body "/setup.cfg"}))))
    (is (empty? (passive/check-setupcfg-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40196" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "setup.cfg"})))]
      (is (some? f))
      (is (= "40196" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vscode-exposure-test
  (testing ".vscode flagged; clean body fine"
    (is (= 1 (count (passive/check-vscode-exposure {:url "https://h/"} {:body ".vscode"}))))
    (is (= 1 (count (passive/check-vscode-exposure {:url "https://h/"} {:body "/.vscode"}))))
    (is (empty? (passive/check-vscode-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40197" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".vscode"})))]
      (is (some? f))
      (is (= "40197" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-idea-exposure-test
  (testing ".idea flagged; clean body fine"
    (is (= 1 (count (passive/check-idea-exposure {:url "https://h/"} {:body ".idea"}))))
    (is (= 1 (count (passive/check-idea-exposure {:url "https://h/"} {:body "/.idea"}))))
    (is (empty? (passive/check-idea-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40198" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".idea"})))]
      (is (some? f))
      (is (= "40198" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-settings-exposure-test
  (testing ".settings flagged; clean body fine"
    (is (= 1 (count (passive/check-settings-exposure {:url "https://h/"} {:body ".settings"}))))
    (is (= 1 (count (passive/check-settings-exposure {:url "https://h/"} {:body "/.settings"}))))
    (is (empty? (passive/check-settings-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40199" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".settings"})))]
      (is (some? f))
      (is (= "40199" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gradle-exposure-test
  (testing ".gradle flagged; clean body fine"
    (is (= 1 (count (passive/check-gradle-exposure {:url "https://h/"} {:body ".gradle"}))))
    (is (= 1 (count (passive/check-gradle-exposure {:url "https://h/"} {:body "/.gradle"}))))
    (is (empty? (passive/check-gradle-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40200" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".gradle"})))]
      (is (some? f))
      (is (= "40200" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-buildgradle-exposure-test
  (testing "build.gradle flagged; clean body fine"
    (is (= 1 (count (passive/check-buildgradle-exposure {:url "https://h/"} {:body "build.gradle"}))))
    (is (= 1 (count (passive/check-buildgradle-exposure {:url "https://h/"} {:body "/build.gradle"}))))
    (is (empty? (passive/check-buildgradle-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40201" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "build.gradle"})))]
      (is (some? f))
      (is (= "40201" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gradlew-exposure-test
  (testing "gradlew flagged; clean body fine"
    (is (= 1 (count (passive/check-gradlew-exposure {:url "https://h/"} {:body "gradlew"}))))
    (is (= 1 (count (passive/check-gradlew-exposure {:url "https://h/"} {:body "/gradlew"}))))
    (is (empty? (passive/check-gradlew-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40202" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gradlew"})))]
      (is (some? f))
      (is (= "40202" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-mvnw-exposure-test
  (testing "mvnw flagged; clean body fine"
    (is (= 1 (count (passive/check-mvnw-exposure {:url "https://h/"} {:body "mvnw"}))))
    (is (= 1 (count (passive/check-mvnw-exposure {:url "https://h/"} {:body "/mvnw"}))))
    (is (empty? (passive/check-mvnw-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40203" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "mvnw"})))]
      (is (some? f))
      (is (= "40203" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pomxml-exposure-test
  (testing "pom.xml flagged; clean body fine"
    (is (= 1 (count (passive/check-pomxml-exposure {:url "https://h/"} {:body "pom.xml"}))))
    (is (= 1 (count (passive/check-pomxml-exposure {:url "https://h/"} {:body "/pom.xml"}))))
    (is (empty? (passive/check-pomxml-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40204" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pom.xml"})))]
      (is (some? f))
      (is (= "40204" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-settingsgradle-exposure-test
  (testing "settings.gradle flagged; clean body fine"
    (is (= 1 (count (passive/check-settingsgradle-exposure {:url "https://h/"} {:body "settings.gradle"}))))
    (is (= 1 (count (passive/check-settingsgradle-exposure {:url "https://h/"} {:body "/settings.gradle"}))))
    (is (empty? (passive/check-settingsgradle-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40205" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "settings.gradle"})))]
      (is (some? f))
      (is (= "40205" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-checkstyle-exposure-test
  (testing "checkstyle flagged; clean body fine"
    (is (= 1 (count (passive/check-checkstyle-exposure {:url "https://h/"} {:body "checkstyle"}))))
    (is (= 1 (count (passive/check-checkstyle-exposure {:url "https://h/"} {:body "/checkstyle"}))))
    (is (empty? (passive/check-checkstyle-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40206" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "checkstyle"})))]
      (is (some? f))
      (is (= "40206" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-sonarproject-exposure-test
  (testing "sonar-project flagged; clean body fine"
    (is (= 1 (count (passive/check-sonarproject-exposure {:url "https://h/"} {:body "sonar-project"}))))
    (is (= 1 (count (passive/check-sonarproject-exposure {:url "https://h/"} {:body "/sonar-project"}))))
    (is (empty? (passive/check-sonarproject-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40207" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "sonar-project"})))]
      (is (some? f))
      (is (= "40207" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-antxml-exposure-test
  (testing "ant.xml flagged; clean body fine"
    (is (= 1 (count (passive/check-antxml-exposure {:url "https://h/"} {:body "ant.xml"}))))
    (is (= 1 (count (passive/check-antxml-exposure {:url "https://h/"} {:body "/ant.xml"}))))
    (is (empty? (passive/check-antxml-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40208" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "ant.xml"})))]
      (is (some? f))
      (is (= "40208" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-ivyxml-exposure-test
  (testing "ivy.xml flagged; clean body fine"
    (is (= 1 (count (passive/check-ivyxml-exposure {:url "https://h/"} {:body "ivy.xml"}))))
    (is (= 1 (count (passive/check-ivyxml-exposure {:url "https://h/"} {:body "/ivy.xml"}))))
    (is (empty? (passive/check-ivyxml-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40209" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "ivy.xml"})))]
      (is (some? f))
      (is (= "40209" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-buildsbt-exposure-test
  (testing "build.sbt flagged; clean body fine"
    (is (= 1 (count (passive/check-buildsbt-exposure {:url "https://h/"} {:body "build.sbt"}))))
    (is (= 1 (count (passive/check-buildsbt-exposure {:url "https://h/"} {:body "/build.sbt"}))))
    (is (empty? (passive/check-buildsbt-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40210" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "build.sbt"})))]
      (is (some? f))
      (is (= "40210" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pmdruleset-exposure-test
  (testing "pmd-ruleset flagged; clean body fine"
    (is (= 1 (count (passive/check-pmdruleset-exposure {:url "https://h/"} {:body "pmd-ruleset"}))))
    (is (= 1 (count (passive/check-pmdruleset-exposure {:url "https://h/"} {:body "/pmd-ruleset"}))))
    (is (empty? (passive/check-pmdruleset-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40211" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pmd-ruleset"})))]
      (is (some? f))
      (is (= "40211" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gemspec-exposure-test
  (testing "gemspec flagged; clean body fine"
    (is (= 1 (count (passive/check-gemspec-exposure {:url "https://h/"} {:body "gemspec"}))))
    (is (= 1 (count (passive/check-gemspec-exposure {:url "https://h/"} {:body "/gemspec"}))))
    (is (empty? (passive/check-gemspec-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40212" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gemspec"})))]
      (is (some? f))
      (is (= "40212" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-podfile-exposure-test
  (testing "Podfile flagged; clean body fine"
    (is (= 1 (count (passive/check-podfile-exposure {:url "https://h/"} {:body "Podfile"}))))
    (is (= 1 (count (passive/check-podfile-exposure {:url "https://h/"} {:body "/Podfile"}))))
    (is (empty? (passive/check-podfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40213" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Podfile"})))]
      (is (some? f))
      (is (= "40213" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-cartfile-exposure-test
  (testing "Cartfile flagged; clean body fine"
    (is (= 1 (count (passive/check-cartfile-exposure {:url "https://h/"} {:body "Cartfile"}))))
    (is (= 1 (count (passive/check-cartfile-exposure {:url "https://h/"} {:body "/Cartfile"}))))
    (is (empty? (passive/check-cartfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40214" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Cartfile"})))]
      (is (some? f))
      (is (= "40214" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-mixexs-exposure-test
  (testing "mix.exs flagged; clean body fine"
    (is (= 1 (count (passive/check-mixexs-exposure {:url "https://h/"} {:body "mix.exs"}))))
    (is (= 1 (count (passive/check-mixexs-exposure {:url "https://h/"} {:body "/mix.exs"}))))
    (is (empty? (passive/check-mixexs-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40215" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "mix.exs"})))]
      (is (some? f))
      (is (= "40215" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-rebarconfig-exposure-test
  (testing "rebar.config flagged; clean body fine"
    (is (= 1 (count (passive/check-rebarconfig-exposure {:url "https://h/"} {:body "rebar.config"}))))
    (is (= 1 (count (passive/check-rebarconfig-exposure {:url "https://h/"} {:body "/rebar.config"}))))
    (is (empty? (passive/check-rebarconfig-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40216" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "rebar.config"})))]
      (is (some? f))
      (is (= "40216" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vagrantfile-exposure-test
  (testing "Vagrantfile flagged; clean body fine"
    (is (= 1 (count (passive/check-vagrantfile-exposure {:url "https://h/"} {:body "Vagrantfile"}))))
    (is (= 1 (count (passive/check-vagrantfile-exposure {:url "https://h/"} {:body "/Vagrantfile"}))))
    (is (empty? (passive/check-vagrantfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40217" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Vagrantfile"})))]
      (is (some? f))
      (is (= "40217" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-berksfile-exposure-test
  (testing "Berksfile flagged; clean body fine"
    (is (= 1 (count (passive/check-berksfile-exposure {:url "https://h/"} {:body "Berksfile"}))))
    (is (= 1 (count (passive/check-berksfile-exposure {:url "https://h/"} {:body "/Berksfile"}))))
    (is (empty? (passive/check-berksfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40218" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Berksfile"})))]
      (is (some? f))
      (is (= "40218" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gemrc-exposure-test
  (testing ".gemrc flagged; clean body fine"
    (is (= 1 (count (passive/check-gemrc-exposure {:url "https://h/"} {:body ".gemrc"}))))
    (is (= 1 (count (passive/check-gemrc-exposure {:url "https://h/"} {:body "/.gemrc"}))))
    (is (empty? (passive/check-gemrc-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40219" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body ".gemrc"})))]
      (is (some? f))
      (is (= "40219" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-fastfile-exposure-test
  (testing "Fastfile flagged; clean body fine"
    (is (= 1 (count (passive/check-fastfile-exposure {:url "https://h/"} {:body "Fastfile"}))))
    (is (= 1 (count (passive/check-fastfile-exposure {:url "https://h/"} {:body "/Fastfile"}))))
    (is (empty? (passive/check-fastfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40220" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Fastfile"})))]
      (is (some? f))
      (is (= "40220" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-matchfile-exposure-test
  (testing "Matchfile flagged; clean body fine"
    (is (= 1 (count (passive/check-matchfile-exposure {:url "https://h/"} {:body "Matchfile"}))))
    (is (= 1 (count (passive/check-matchfile-exposure {:url "https://h/"} {:body "/Matchfile"}))))
    (is (empty? (passive/check-matchfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40221" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Matchfile"})))]
      (is (some? f))
      (is (= "40221" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-appfile-exposure-test
  (testing "Appfile flagged; clean body fine"
    (is (= 1 (count (passive/check-appfile-exposure {:url "https://h/"} {:body "Appfile"}))))
    (is (= 1 (count (passive/check-appfile-exposure {:url "https://h/"} {:body "/Appfile"}))))
    (is (empty? (passive/check-appfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40222" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Appfile"})))]
      (is (some? f))
      (is (= "40222" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-deliverfile-exposure-test
  (testing "Deliverfile flagged; clean body fine"
    (is (= 1 (count (passive/check-deliverfile-exposure {:url "https://h/"} {:body "Deliverfile"}))))
    (is (= 1 (count (passive/check-deliverfile-exposure {:url "https://h/"} {:body "/Deliverfile"}))))
    (is (empty? (passive/check-deliverfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40223" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Deliverfile"})))]
      (is (some? f))
      (is (= "40223" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pluginfile-exposure-test
  (testing "Pluginfile flagged; clean body fine"
    (is (= 1 (count (passive/check-pluginfile-exposure {:url "https://h/"} {:body "Pluginfile"}))))
    (is (= 1 (count (passive/check-pluginfile-exposure {:url "https://h/"} {:body "/Pluginfile"}))))
    (is (empty? (passive/check-pluginfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40224" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Pluginfile"})))]
      (is (some? f))
      (is (= "40224" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-brewfilelock-exposure-test
  (testing "Brewfile.lock flagged; clean body fine"
    (is (= 1 (count (passive/check-brewfilelock-exposure {:url "https://h/"} {:body "Brewfile.lock"}))))
    (is (= 1 (count (passive/check-brewfilelock-exposure {:url "https://h/"} {:body "/Brewfile.lock"}))))
    (is (empty? (passive/check-brewfilelock-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40225" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Brewfile.lock"})))]
      (is (some? f))
      (is (= "40225" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-guardfile-exposure-test
  (testing "Guardfile flagged; clean body fine"
    (is (= 1 (count (passive/check-guardfile-exposure {:url "https://h/"} {:body "Guardfile"}))))
    (is (= 1 (count (passive/check-guardfile-exposure {:url "https://h/"} {:body "/Guardfile"}))))
    (is (empty? (passive/check-guardfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40226" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Guardfile"})))]
      (is (some? f))
      (is (= "40226" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gymfile-exposure-test
  (testing "Gymfile flagged; clean body fine"
    (is (= 1 (count (passive/check-gymfile-exposure {:url "https://h/"} {:body "Gymfile"}))))
    (is (= 1 (count (passive/check-gymfile-exposure {:url "https://h/"} {:body "/Gymfile"}))))
    (is (empty? (passive/check-gymfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40227" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Gymfile"})))]
      (is (some? f))
      (is (= "40227" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-scanfile-exposure-test
  (testing "Scanfile flagged; clean body fine"
    (is (= 1 (count (passive/check-scanfile-exposure {:url "https://h/"} {:body "Scanfile"}))))
    (is (= 1 (count (passive/check-scanfile-exposure {:url "https://h/"} {:body "/Scanfile"}))))
    (is (empty? (passive/check-scanfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40228" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Scanfile"})))]
      (is (some? f))
      (is (= "40228" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-snapfile-exposure-test
  (testing "Snapfile flagged; clean body fine"
    (is (= 1 (count (passive/check-snapfile-exposure {:url "https://h/"} {:body "Snapfile"}))))
    (is (= 1 (count (passive/check-snapfile-exposure {:url "https://h/"} {:body "/Snapfile"}))))
    (is (empty? (passive/check-snapfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40229" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Snapfile"})))]
      (is (some? f))
      (is (= "40229" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-sighfile-exposure-test
  (testing "Sighfile flagged; clean body fine"
    (is (= 1 (count (passive/check-sighfile-exposure {:url "https://h/"} {:body "Sighfile"}))))
    (is (= 1 (count (passive/check-sighfile-exposure {:url "https://h/"} {:body "/Sighfile"}))))
    (is (empty? (passive/check-sighfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40230" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Sighfile"})))]
      (is (some? f))
      (is (= "40230" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-capfile-exposure-test
  (testing "Capfile flagged; clean body fine"
    (is (= 1 (count (passive/check-capfile-exposure {:url "https://h/"} {:body "Capfile"}))))
    (is (= 1 (count (passive/check-capfile-exposure {:url "https://h/"} {:body "/Capfile"}))))
    (is (empty? (passive/check-capfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40231" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Capfile"})))]
      (is (some? f))
      (is (= "40231" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-cheffile-exposure-test
  (testing "Cheffile flagged; clean body fine"
    (is (= 1 (count (passive/check-cheffile-exposure {:url "https://h/"} {:body "Cheffile"}))))
    (is (= 1 (count (passive/check-cheffile-exposure {:url "https://h/"} {:body "/Cheffile"}))))
    (is (empty? (passive/check-cheffile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40232" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Cheffile"})))]
      (is (some? f))
      (is (= "40232" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-demeter-exposure-test
  (testing "Demeter flagged; clean body fine"
    (is (= 1 (count (passive/check-demeter-exposure {:url "https://h/"} {:body "Demeter"}))))
    (is (= 1 (count (passive/check-demeter-exposure {:url "https://h/"} {:body "/Demeter"}))))
    (is (empty? (passive/check-demeter-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40233" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Demeter"})))]
      (is (some? f))
      (is (= "40233" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-maidfile-exposure-test
  (testing "Maidfile flagged; clean body fine"
    (is (= 1 (count (passive/check-maidfile-exposure {:url "https://h/"} {:body "Maidfile"}))))
    (is (= 1 (count (passive/check-maidfile-exposure {:url "https://h/"} {:body "/Maidfile"}))))
    (is (empty? (passive/check-maidfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40234" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Maidfile"})))]
      (is (some? f))
      (is (= "40234" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-maze-exposure-test
  (testing "Maze flagged; clean body fine"
    (is (= 1 (count (passive/check-maze-exposure {:url "https://h/"} {:body "Maze"}))))
    (is (= 1 (count (passive/check-maze-exposure {:url "https://h/"} {:body "/Maze"}))))
    (is (empty? (passive/check-maze-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40235" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Maze"})))]
      (is (some? f))
      (is (= "40235" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-crowds-exposure-test
  (testing "Crowds flagged; clean body fine"
    (is (= 1 (count (passive/check-crowds-exposure {:url "https://h/"} {:body "Crowds"}))))
    (is (= 1 (count (passive/check-crowds-exposure {:url "https://h/"} {:body "/Crowds"}))))
    (is (empty? (passive/check-crowds-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40236" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Crowds"})))]
      (is (some? f))
      (is (= "40236" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-laforge-exposure-test
  (testing "Laforge flagged; clean body fine"
    (is (= 1 (count (passive/check-laforge-exposure {:url "https://h/"} {:body "Laforge"}))))
    (is (= 1 (count (passive/check-laforge-exposure {:url "https://h/"} {:body "/Laforge"}))))
    (is (empty? (passive/check-laforge-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40237" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Laforge"})))]
      (is (some? f))
      (is (= "40237" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-adilmaqdansi-exposure-test
  (testing "Adilmaqdansi flagged; clean body fine"
    (is (= 1 (count (passive/check-adilmaqdansi-exposure {:url "https://h/"} {:body "Adilmaqdansi"}))))
    (is (= 1 (count (passive/check-adilmaqdansi-exposure {:url "https://h/"} {:body "/Adilmaqdansi"}))))
    (is (empty? (passive/check-adilmaqdansi-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40238" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Adilmaqdansi"})))]
      (is (some? f))
      (is (= "40238" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-krabber-exposure-test
  (testing "Krabber flagged; clean body fine"
    (is (= 1 (count (passive/check-krabber-exposure {:url "https://h/"} {:body "Krabber"}))))
    (is (= 1 (count (passive/check-krabber-exposure {:url "https://h/"} {:body "/Krabber"}))))
    (is (empty? (passive/check-krabber-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40239" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Krabber"})))]
      (is (some? f))
      (is (= "40239" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-burnside-exposure-test
  (testing "Burnside flagged; clean body fine"
    (is (= 1 (count (passive/check-burnside-exposure {:url "https://h/"} {:body "Burnside"}))))
    (is (= 1 (count (passive/check-burnside-exposure {:url "https://h/"} {:body "/Burnside"}))))
    (is (empty? (passive/check-burnside-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40240" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Burnside"})))]
      (is (some? f))
      (is (= "40240" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-spycraft-exposure-test
  (testing "Spycraft flagged; clean body fine"
    (is (= 1 (count (passive/check-spycraft-exposure {:url "https://h/"} {:body "Spycraft"}))))
    (is (= 1 (count (passive/check-spycraft-exposure {:url "https://h/"} {:body "/Spycraft"}))))
    (is (empty? (passive/check-spycraft-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40241" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Spycraft"})))]
      (is (some? f))
      (is (= "40241" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-deathscreen-exposure-test
  (testing "Deathscreen flagged; clean body fine"
    (is (= 1 (count (passive/check-deathscreen-exposure {:url "https://h/"} {:body "Deathscreen"}))))
    (is (= 1 (count (passive/check-deathscreen-exposure {:url "https://h/"} {:body "/Deathscreen"}))))
    (is (empty? (passive/check-deathscreen-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40242" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Deathscreen"})))]
      (is (some? f))
      (is (= "40242" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-jerviss-exposure-test
  (testing "Jerviss flagged; clean body fine"
    (is (= 1 (count (passive/check-jerviss-exposure {:url "https://h/"} {:body "Jerviss"}))))
    (is (= 1 (count (passive/check-jerviss-exposure {:url "https://h/"} {:body "/Jerviss"}))))
    (is (empty? (passive/check-jerviss-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40243" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Jerviss"})))]
      (is (some? f))
      (is (= "40243" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-dangerfile-exposure-test
  (testing "Dangerfile flagged; clean body fine"
    (is (= 1 (count (passive/check-dangerfile-exposure {:url "https://h/"} {:body "Dangerfile"}))))
    (is (= 1 (count (passive/check-dangerfile-exposure {:url "https://h/"} {:body "/Dangerfile"}))))
    (is (empty? (passive/check-dangerfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40244" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Dangerfile"})))]
      (is (some? f))
      (is (= "40244" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-rakefile-exposure-test
  (testing "Rakefile flagged; clean body fine"
    (is (= 1 (count (passive/check-rakefile-exposure {:url "https://h/"} {:body "Rakefile"}))))
    (is (= 1 (count (passive/check-rakefile-exposure {:url "https://h/"} {:body "/Rakefile"}))))
    (is (empty? (passive/check-rakefile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40245" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Rakefile"})))]
      (is (some? f))
      (is (= "40245" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-justfile-exposure-test
  (testing "Justfile flagged; clean body fine"
    (is (= 1 (count (passive/check-justfile-exposure {:url "https://h/"} {:body "Justfile"}))))
    (is (= 1 (count (passive/check-justfile-exposure {:url "https://h/"} {:body "/Justfile"}))))
    (is (empty? (passive/check-justfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40246" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Justfile"})))]
      (is (some? f))
      (is (= "40246" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-procfile-exposure-test
  (testing "Procfile flagged; clean body fine"
    (is (= 1 (count (passive/check-procfile-exposure {:url "https://h/"} {:body "Procfile"}))))
    (is (= 1 (count (passive/check-procfile-exposure {:url "https://h/"} {:body "/Procfile"}))))
    (is (empty? (passive/check-procfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40247" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Procfile"})))]
      (is (some? f))
      (is (= "40247" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-makefile-exposure-test
  (testing "Makefile flagged; clean body fine"
    (is (= 1 (count (passive/check-makefile-exposure {:url "https://h/"} {:body "Makefile"}))))
    (is (= 1 (count (passive/check-makefile-exposure {:url "https://h/"} {:body "/Makefile"}))))
    (is (empty? (passive/check-makefile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40248" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Makefile"})))]
      (is (some? f))
      (is (= "40248" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-dockercompose-exposure-test
  (testing "docker-compose.yml flagged; clean body fine"
    (is (= 1 (count (passive/check-dockercompose-exposure {:url "https://h/"} {:body "docker-compose.yml"}))))
    (is (= 1 (count (passive/check-dockercompose-exposure {:url "https://h/"} {:body "/docker-compose.yml"}))))
    (is (empty? (passive/check-dockercompose-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40249" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "docker-compose.yml"})))]
      (is (some? f))
      (is (= "40249" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gemfile-exposure-test
  (testing "Gemfile flagged; Gemfile.lock excluded; clean body fine"
    (is (= 1 (count (passive/check-gemfile-exposure {:url "https://h/"} {:body "Gemfile"}))))
    (is (= 1 (count (passive/check-gemfile-exposure {:url "https://h/"} {:body "/Gemfile"}))))
    (is (empty? (passive/check-gemfile-exposure {:url "https://h/"} {:body "Gemfile.lock"})))
    (is (empty? (passive/check-gemfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40250" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Gemfile"})))]
      (is (some? f))
      (is (= "40250" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pipfile-exposure-test
  (testing "Pipfile flagged; Pipfile.lock excluded; clean body fine"
    (is (= 1 (count (passive/check-pipfile-exposure {:url "https://h/"} {:body "Pipfile"}))))
    (is (= 1 (count (passive/check-pipfile-exposure {:url "https://h/"} {:body "/Pipfile"}))))
    (is (empty? (passive/check-pipfile-exposure {:url "https://h/"} {:body "Pipfile.lock"})))
    (is (empty? (passive/check-pipfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40251" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Pipfile"})))]
      (is (some? f))
      (is (= "40251" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-earthfile-exposure-test
  (testing "Earthfile flagged; clean body fine"
    (is (= 1 (count (passive/check-earthfile-exposure {:url "https://h/"} {:body "Earthfile"}))))
    (is (= 1 (count (passive/check-earthfile-exposure {:url "https://h/"} {:body "/Earthfile"}))))
    (is (empty? (passive/check-earthfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40252" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Earthfile"})))]
      (is (some? f))
      (is (= "40252" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-tiltfile-exposure-test
  (testing "Tiltfile flagged; clean body fine"
    (is (= 1 (count (passive/check-tiltfile-exposure {:url "https://h/"} {:body "Tiltfile"}))))
    (is (= 1 (count (passive/check-tiltfile-exposure {:url "https://h/"} {:body "/Tiltfile"}))))
    (is (empty? (passive/check-tiltfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40253" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Tiltfile"})))]
      (is (some? f))
      (is (= "40253" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-taskfile-exposure-test
  (testing "Taskfile.yml flagged; clean body fine"
    (is (= 1 (count (passive/check-taskfile-exposure {:url "https://h/"} {:body "Taskfile.yml"}))))
    (is (= 1 (count (passive/check-taskfile-exposure {:url "https://h/"} {:body "/Taskfile.yml"}))))
    (is (empty? (passive/check-taskfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40254" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Taskfile.yml"})))]
      (is (some? f))
      (is (= "40254" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-skaffoldfile-exposure-test
  (testing "Skaffoldfile flagged; clean body fine"
    (is (= 1 (count (passive/check-skaffoldfile-exposure {:url "https://h/"} {:body "Skaffoldfile"}))))
    (is (= 1 (count (passive/check-skaffoldfile-exposure {:url "https://h/"} {:body "/Skaffoldfile"}))))
    (is (empty? (passive/check-skaffoldfile-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40255" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "Skaffoldfile"})))]
      (is (some? f))
      (is (= "40255" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-flakenix-exposure-test
  (testing "flake.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-flakenix-exposure {:url "https://h/"} {:body "flake.nix"}))))
    (is (= 1 (count (passive/check-flakenix-exposure {:url "https://h/"} {:body "/flake.nix"}))))
    (is (empty? (passive/check-flakenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40256" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "flake.nix"})))]
      (is (some? f))
      (is (= "40256" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-shellnix-exposure-test
  (testing "shell.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-shellnix-exposure {:url "https://h/"} {:body "shell.nix"}))))
    (is (= 1 (count (passive/check-shellnix-exposure {:url "https://h/"} {:body "/shell.nix"}))))
    (is (empty? (passive/check-shellnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40257" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "shell.nix"})))]
      (is (some? f))
      (is (= "40257" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-defaultnix-exposure-test
  (testing "default.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-defaultnix-exposure {:url "https://h/"} {:body "default.nix"}))))
    (is (= 1 (count (passive/check-defaultnix-exposure {:url "https://h/"} {:body "/default.nix"}))))
    (is (empty? (passive/check-defaultnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40258" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "default.nix"})))]
      (is (some? f))
      (is (= "40258" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-homenix-exposure-test
  (testing "home.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-homenix-exposure {:url "https://h/"} {:body "home.nix"}))))
    (is (= 1 (count (passive/check-homenix-exposure {:url "https://h/"} {:body "/home.nix"}))))
    (is (empty? (passive/check-homenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40259" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "home.nix"})))]
      (is (some? f))
      (is (= "40259" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-configurationnix-exposure-test
  (testing "configuration.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-configurationnix-exposure {:url "https://h/"} {:body "configuration.nix"}))))
    (is (= 1 (count (passive/check-configurationnix-exposure {:url "https://h/"} {:body "/configuration.nix"}))))
    (is (empty? (passive/check-configurationnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40260" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "configuration.nix"})))]
      (is (some? f))
      (is (= "40260" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-hardwareconfigurationnix-exposure-test
  (testing "hardware-configuration.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-hardwareconfigurationnix-exposure {:url "https://h/"} {:body "hardware-configuration.nix"}))))
    (is (= 1 (count (passive/check-hardwareconfigurationnix-exposure {:url "https://h/"} {:body "/hardware-configuration.nix"}))))
    (is (empty? (passive/check-hardwareconfigurationnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40261" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "hardware-configuration.nix"})))]
      (is (some? f))
      (is (= "40261" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-networkingnix-exposure-test
  (testing "networking.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-networkingnix-exposure {:url "https://h/"} {:body "networking.nix"}))))
    (is (= 1 (count (passive/check-networkingnix-exposure {:url "https://h/"} {:body "/networking.nix"}))))
    (is (empty? (passive/check-networkingnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40262" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "networking.nix"})))]
      (is (some? f))
      (is (= "40262" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-servicesnix-exposure-test
  (testing "services.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-servicesnix-exposure {:url "https://h/"} {:body "services.nix"}))))
    (is (= 1 (count (passive/check-servicesnix-exposure {:url "https://h/"} {:body "/services.nix"}))))
    (is (empty? (passive/check-servicesnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40263" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "services.nix"})))]
      (is (some? f))
      (is (= "40263" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-programsnix-exposure-test
  (testing "programs.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-programsnix-exposure {:url "https://h/"} {:body "programs.nix"}))))
    (is (= 1 (count (passive/check-programsnix-exposure {:url "https://h/"} {:body "/programs.nix"}))))
    (is (empty? (passive/check-programsnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40264" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "programs.nix"})))]
      (is (some? f))
      (is (= "40264" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-environmentnix-exposure-test
  (testing "environment.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-environmentnix-exposure {:url "https://h/"} {:body "environment.nix"}))))
    (is (= 1 (count (passive/check-environmentnix-exposure {:url "https://h/"} {:body "/environment.nix"}))))
    (is (empty? (passive/check-environmentnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40265" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "environment.nix"})))]
      (is (some? f))
      (is (= "40265" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-usersnix-exposure-test
  (testing "users.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-usersnix-exposure {:url "https://h/"} {:body "users.nix"}))))
    (is (= 1 (count (passive/check-usersnix-exposure {:url "https://h/"} {:body "/users.nix"}))))
    (is (empty? (passive/check-usersnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40266" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "users.nix"})))]
      (is (some? f))
      (is (= "40266" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-packagesnix-exposure-test
  (testing "packages.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-packagesnix-exposure {:url "https://h/"} {:body "packages.nix"}))))
    (is (= 1 (count (passive/check-packagesnix-exposure {:url "https://h/"} {:body "/packages.nix"}))))
    (is (empty? (passive/check-packagesnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40267" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "packages.nix"})))]
      (is (some? f))
      (is (= "40267" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-securitynix-exposure-test
  (testing "security.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-securitynix-exposure {:url "https://h/"} {:body "security.nix"}))))
    (is (= 1 (count (passive/check-securitynix-exposure {:url "https://h/"} {:body "/security.nix"}))))
    (is (empty? (passive/check-securitynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40268" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "security.nix"})))]
      (is (some? f))
      (is (= "40268" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-xservernix-exposure-test
  (testing "xserver.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-xservernix-exposure {:url "https://h/"} {:body "xserver.nix"}))))
    (is (= 1 (count (passive/check-xservernix-exposure {:url "https://h/"} {:body "/xserver.nix"}))))
    (is (empty? (passive/check-xservernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40269" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "xserver.nix"})))]
      (is (some? f))
      (is (= "40269" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-bootnix-exposure-test
  (testing "boot.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-bootnix-exposure {:url "https://h/"} {:body "boot.nix"}))))
    (is (= 1 (count (passive/check-bootnix-exposure {:url "https://h/"} {:body "/boot.nix"}))))
    (is (empty? (passive/check-bootnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40270" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "boot.nix"})))]
      (is (some? f))
      (is (= "40270" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-fontsnix-exposure-test
  (testing "fonts.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-fontsnix-exposure {:url "https://h/"} {:body "fonts.nix"}))))
    (is (= 1 (count (passive/check-fontsnix-exposure {:url "https://h/"} {:body "/fonts.nix"}))))
    (is (empty? (passive/check-fontsnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40271" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "fonts.nix"})))]
      (is (some? f))
      (is (= "40271" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-consolenix-exposure-test
  (testing "console.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-consolenix-exposure {:url "https://h/"} {:body "console.nix"}))))
    (is (= 1 (count (passive/check-consolenix-exposure {:url "https://h/"} {:body "/console.nix"}))))
    (is (empty? (passive/check-consolenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40272" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "console.nix"})))]
      (is (some? f))
      (is (= "40272" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-soundnix-exposure-test
  (testing "sound.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-soundnix-exposure {:url "https://h/"} {:body "sound.nix"}))))
    (is (= 1 (count (passive/check-soundnix-exposure {:url "https://h/"} {:body "/sound.nix"}))))
    (is (empty? (passive/check-soundnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40273" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "sound.nix"})))]
      (is (some? f))
      (is (= "40273" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-printingnix-exposure-test
  (testing "printing.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-printingnix-exposure {:url "https://h/"} {:body "printing.nix"}))))
    (is (= 1 (count (passive/check-printingnix-exposure {:url "https://h/"} {:body "/printing.nix"}))))
    (is (empty? (passive/check-printingnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40274" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "printing.nix"})))]
      (is (some? f))
      (is (= "40274" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-bluetoothnix-exposure-test
  (testing "bluetooth.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-bluetoothnix-exposure {:url "https://h/"} {:body "bluetooth.nix"}))))
    (is (= 1 (count (passive/check-bluetoothnix-exposure {:url "https://h/"} {:body "/bluetooth.nix"}))))
    (is (empty? (passive/check-bluetoothnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40275" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "bluetooth.nix"})))]
      (is (some? f))
      (is (= "40275" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-avahinix-exposure-test
  (testing "avahi.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-avahinix-exposure {:url "https://h/"} {:body "avahi.nix"}))))
    (is (= 1 (count (passive/check-avahinix-exposure {:url "https://h/"} {:body "/avahi.nix"}))))
    (is (empty? (passive/check-avahinix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40276" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "avahi.nix"})))]
      (is (some? f))
      (is (= "40276" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pipewirenix-exposure-test
  (testing "pipewire.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-pipewirenix-exposure {:url "https://h/"} {:body "pipewire.nix"}))))
    (is (= 1 (count (passive/check-pipewirenix-exposure {:url "https://h/"} {:body "/pipewire.nix"}))))
    (is (empty? (passive/check-pipewirenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40277" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pipewire.nix"})))]
      (is (some? f))
      (is (= "40277" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pulseaudionix-exposure-test
  (testing "pulseaudio.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-pulseaudionix-exposure {:url "https://h/"} {:body "pulseaudio.nix"}))))
    (is (= 1 (count (passive/check-pulseaudionix-exposure {:url "https://h/"} {:body "/pulseaudio.nix"}))))
    (is (empty? (passive/check-pulseaudionix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40278" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pulseaudio.nix"})))]
      (is (some? f))
      (is (= "40278" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-sshnix-exposure-test
  (testing "ssh.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-sshnix-exposure {:url "https://h/"} {:body "ssh.nix"}))))
    (is (= 1 (count (passive/check-sshnix-exposure {:url "https://h/"} {:body "/ssh.nix"}))))
    (is (empty? (passive/check-sshnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40279" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "ssh.nix"})))]
      (is (some? f))
      (is (= "40279" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-nginxnix-exposure-test
  (testing "nginx.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-nginxnix-exposure {:url "https://h/"} {:body "nginx.nix"}))))
    (is (= 1 (count (passive/check-nginxnix-exposure {:url "https://h/"} {:body "/nginx.nix"}))))
    (is (empty? (passive/check-nginxnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40280" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "nginx.nix"})))]
      (is (some? f))
      (is (= "40280" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-postgresnix-exposure-test
  (testing "postgres.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-postgresnix-exposure {:url "https://h/"} {:body "postgres.nix"}))))
    (is (= 1 (count (passive/check-postgresnix-exposure {:url "https://h/"} {:body "/postgres.nix"}))))
    (is (empty? (passive/check-postgresnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40281" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "postgres.nix"})))]
      (is (some? f))
      (is (= "40281" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-mysqlnix-exposure-test
  (testing "mysql.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-mysqlnix-exposure {:url "https://h/"} {:body "mysql.nix"}))))
    (is (= 1 (count (passive/check-mysqlnix-exposure {:url "https://h/"} {:body "/mysql.nix"}))))
    (is (empty? (passive/check-mysqlnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40282" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "mysql.nix"})))]
      (is (some? f))
      (is (= "40282" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-redisnix-exposure-test
  (testing "redis.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-redisnix-exposure {:url "https://h/"} {:body "redis.nix"}))))
    (is (= 1 (count (passive/check-redisnix-exposure {:url "https://h/"} {:body "/redis.nix"}))))
    (is (empty? (passive/check-redisnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40283" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "redis.nix"})))]
      (is (some? f))
      (is (= "40283" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-dockernix-exposure-test
  (testing "docker.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-dockernix-exposure {:url "https://h/"} {:body "docker.nix"}))))
    (is (= 1 (count (passive/check-dockernix-exposure {:url "https://h/"} {:body "/docker.nix"}))))
    (is (empty? (passive/check-dockernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40284" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "docker.nix"})))]
      (is (some? f))
      (is (= "40284" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-podmannix-exposure-test
  (testing "podman.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-podmannix-exposure {:url "https://h/"} {:body "podman.nix"}))))
    (is (= 1 (count (passive/check-podmannix-exposure {:url "https://h/"} {:body "/podman.nix"}))))
    (is (empty? (passive/check-podmannix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40285" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "podman.nix"})))]
      (is (some? f))
      (is (= "40285" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-kubernetesnix-exposure-test
  (testing "kubernetes.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-kubernetesnix-exposure {:url "https://h/"} {:body "kubernetes.nix"}))))
    (is (= 1 (count (passive/check-kubernetesnix-exposure {:url "https://h/"} {:body "/kubernetes.nix"}))))
    (is (empty? (passive/check-kubernetesnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40286" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "kubernetes.nix"})))]
      (is (some? f))
      (is (= "40286" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-jenkinsnix-exposure-test
  (testing "jenkins.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-jenkinsnix-exposure {:url "https://h/"} {:body "jenkins.nix"}))))
    (is (= 1 (count (passive/check-jenkinsnix-exposure {:url "https://h/"} {:body "/jenkins.nix"}))))
    (is (empty? (passive/check-jenkinsnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40287" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "jenkins.nix"})))]
      (is (some? f))
      (is (= "40287" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gitlabnix-exposure-test
  (testing "gitlab.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-gitlabnix-exposure {:url "https://h/"} {:body "gitlab.nix"}))))
    (is (= 1 (count (passive/check-gitlabnix-exposure {:url "https://h/"} {:body "/gitlab.nix"}))))
    (is (empty? (passive/check-gitlabnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40288" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gitlab.nix"})))]
      (is (some? f))
      (is (= "40288" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-grafananix-exposure-test
  (testing "grafana.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-grafananix-exposure {:url "https://h/"} {:body "grafana.nix"}))))
    (is (= 1 (count (passive/check-grafananix-exposure {:url "https://h/"} {:body "/grafana.nix"}))))
    (is (empty? (passive/check-grafananix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40289" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "grafana.nix"})))]
      (is (some? f))
      (is (= "40289" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-prometheusnix-exposure-test
  (testing "prometheus.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-prometheusnix-exposure {:url "https://h/"} {:body "prometheus.nix"}))))
    (is (= 1 (count (passive/check-prometheusnix-exposure {:url "https://h/"} {:body "/prometheus.nix"}))))
    (is (empty? (passive/check-prometheusnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40290" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "prometheus.nix"})))]
      (is (some? f))
      (is (= "40290" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-elasticsearchnix-exposure-test
  (testing "elasticsearch.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-elasticsearchnix-exposure {:url "https://h/"} {:body "elasticsearch.nix"}))))
    (is (= 1 (count (passive/check-elasticsearchnix-exposure {:url "https://h/"} {:body "/elasticsearch.nix"}))))
    (is (empty? (passive/check-elasticsearchnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40291" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "elasticsearch.nix"})))]
      (is (some? f))
      (is (= "40291" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-kibananix-exposure-test
  (testing "kibana.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-kibananix-exposure {:url "https://h/"} {:body "kibana.nix"}))))
    (is (= 1 (count (passive/check-kibananix-exposure {:url "https://h/"} {:body "/kibana.nix"}))))
    (is (empty? (passive/check-kibananix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40292" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "kibana.nix"})))]
      (is (some? f))
      (is (= "40292" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-influxdbnix-exposure-test
  (testing "influxdb.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-influxdbnix-exposure {:url "https://h/"} {:body "influxdb.nix"}))))
    (is (= 1 (count (passive/check-influxdbnix-exposure {:url "https://h/"} {:body "/influxdb.nix"}))))
    (is (empty? (passive/check-influxdbnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40293" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "influxdb.nix"})))]
      (is (some? f))
      (is (= "40293" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-cassandranix-exposure-test
  (testing "cassandra.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-cassandranix-exposure {:url "https://h/"} {:body "cassandra.nix"}))))
    (is (= 1 (count (passive/check-cassandranix-exposure {:url "https://h/"} {:body "/cassandra.nix"}))))
    (is (empty? (passive/check-cassandranix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40294" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "cassandra.nix"})))]
      (is (some? f))
      (is (= "40294" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-mongodbnix-exposure-test
  (testing "mongodb.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-mongodbnix-exposure {:url "https://h/"} {:body "mongodb.nix"}))))
    (is (= 1 (count (passive/check-mongodbnix-exposure {:url "https://h/"} {:body "/mongodb.nix"}))))
    (is (empty? (passive/check-mongodbnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40295" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "mongodb.nix"})))]
      (is (some? f))
      (is (= "40295" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-cockroachdbnix-exposure-test
  (testing "cockroachdb.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-cockroachdbnix-exposure {:url "https://h/"} {:body "cockroachdb.nix"}))))
    (is (= 1 (count (passive/check-cockroachdbnix-exposure {:url "https://h/"} {:body "/cockroachdb.nix"}))))
    (is (empty? (passive/check-cockroachdbnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40296" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "cockroachdb.nix"})))]
      (is (some? f))
      (is (= "40296" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-scylladbnix-exposure-test
  (testing "scylladb.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-scylladbnix-exposure {:url "https://h/"} {:body "scylladb.nix"}))))
    (is (= 1 (count (passive/check-scylladbnix-exposure {:url "https://h/"} {:body "/scylladb.nix"}))))
    (is (empty? (passive/check-scylladbnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40297" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "scylladb.nix"})))]
      (is (some? f))
      (is (= "40297" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-solrnix-exposure-test
  (testing "solr.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-solrnix-exposure {:url "https://h/"} {:body "solr.nix"}))))
    (is (= 1 (count (passive/check-solrnix-exposure {:url "https://h/"} {:body "/solr.nix"}))))
    (is (empty? (passive/check-solrnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40298" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "solr.nix"})))]
      (is (some? f))
      (is (= "40298" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-memcachednix-exposure-test
  (testing "memcached.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-memcachednix-exposure {:url "https://h/"} {:body "memcached.nix"}))))
    (is (= 1 (count (passive/check-memcachednix-exposure {:url "https://h/"} {:body "/memcached.nix"}))))
    (is (empty? (passive/check-memcachednix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40299" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "memcached.nix"})))]
      (is (some? f))
      (is (= "40299" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-etcdnix-exposure-test
  (testing "etcd.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-etcdnix-exposure {:url "https://h/"} {:body "etcd.nix"}))))
    (is (= 1 (count (passive/check-etcdnix-exposure {:url "https://h/"} {:body "/etcd.nix"}))))
    (is (empty? (passive/check-etcdnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40300" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "etcd.nix"})))]
      (is (some? f))
      (is (= "40300" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-zookeepernix-exposure-test
  (testing "zookeeper.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-zookeepernix-exposure {:url "https://h/"} {:body "zookeeper.nix"}))))
    (is (= 1 (count (passive/check-zookeepernix-exposure {:url "https://h/"} {:body "/zookeeper.nix"}))))
    (is (empty? (passive/check-zookeepernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40301" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "zookeeper.nix"})))]
      (is (some? f))
      (is (= "40301" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-rabbitmqnix-exposure-test
  (testing "rabbitmq.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-rabbitmqnix-exposure {:url "https://h/"} {:body "rabbitmq.nix"}))))
    (is (= 1 (count (passive/check-rabbitmqnix-exposure {:url "https://h/"} {:body "/rabbitmq.nix"}))))
    (is (empty? (passive/check-rabbitmqnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40302" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "rabbitmq.nix"})))]
      (is (some? f))
      (is (= "40302" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-varnishnix-exposure-test
  (testing "varnish.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-varnishnix-exposure {:url "https://h/"} {:body "varnish.nix"}))))
    (is (= 1 (count (passive/check-varnishnix-exposure {:url "https://h/"} {:body "/varnish.nix"}))))
    (is (empty? (passive/check-varnishnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40303" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "varnish.nix"})))]
      (is (some? f))
      (is (= "40303" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-squidnix-exposure-test
  (testing "squid.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-squidnix-exposure {:url "https://h/"} {:body "squid.nix"}))))
    (is (= 1 (count (passive/check-squidnix-exposure {:url "https://h/"} {:body "/squid.nix"}))))
    (is (empty? (passive/check-squidnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40304" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "squid.nix"})))]
      (is (some? f))
      (is (= "40304" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-caddynix-exposure-test
  (testing "caddy.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-caddynix-exposure {:url "https://h/"} {:body "caddy.nix"}))))
    (is (= 1 (count (passive/check-caddynix-exposure {:url "https://h/"} {:body "/caddy.nix"}))))
    (is (empty? (passive/check-caddynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40305" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "caddy.nix"})))]
      (is (some? f))
      (is (= "40305" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-traefiknix-exposure-test
  (testing "traefik.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-traefiknix-exposure {:url "https://h/"} {:body "traefik.nix"}))))
    (is (= 1 (count (passive/check-traefiknix-exposure {:url "https://h/"} {:body "/traefik.nix"}))))
    (is (empty? (passive/check-traefiknix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40306" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "traefik.nix"})))]
      (is (some? f))
      (is (= "40306" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-jellyfinnix-exposure-test
  (testing "jellyfin.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-jellyfinnix-exposure {:url "https://h/"} {:body "jellyfin.nix"}))))
    (is (= 1 (count (passive/check-jellyfinnix-exposure {:url "https://h/"} {:body "/jellyfin.nix"}))))
    (is (empty? (passive/check-jellyfinnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40307" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "jellyfin.nix"})))]
      (is (some? f))
      (is (= "40307" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-plexnix-exposure-test
  (testing "plex.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-plexnix-exposure {:url "https://h/"} {:body "plex.nix"}))))
    (is (= 1 (count (passive/check-plexnix-exposure {:url "https://h/"} {:body "/plex.nix"}))))
    (is (empty? (passive/check-plexnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40308" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "plex.nix"})))]
      (is (some? f))
      (is (= "40308" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-sonarrnix-exposure-test
  (testing "sonarr.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-sonarrnix-exposure {:url "https://h/"} {:body "sonarr.nix"}))))
    (is (= 1 (count (passive/check-sonarrnix-exposure {:url "https://h/"} {:body "/sonarr.nix"}))))
    (is (empty? (passive/check-sonarrnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40309" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "sonarr.nix"})))]
      (is (some? f))
      (is (= "40309" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-radicalenix-exposure-test
  (testing "radicale.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-radicalenix-exposure {:url "https://h/"} {:body "radicale.nix"}))))
    (is (= 1 (count (passive/check-radicalenix-exposure {:url "https://h/"} {:body "/radicale.nix"}))))
    (is (empty? (passive/check-radicalenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40310" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "radicale.nix"})))]
      (is (some? f))
      (is (= "40310" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-paperlessnix-exposure-test
  (testing "paperless.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-paperlessnix-exposure {:url "https://h/"} {:body "paperless.nix"}))))
    (is (= 1 (count (passive/check-paperlessnix-exposure {:url "https://h/"} {:body "/paperless.nix"}))))
    (is (empty? (passive/check-paperlessnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40311" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "paperless.nix"})))]
      (is (some? f))
      (is (= "40311" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-kavitanix-exposure-test
  (testing "kavita.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-kavitanix-exposure {:url "https://h/"} {:body "kavita.nix"}))))
    (is (= 1 (count (passive/check-kavitanix-exposure {:url "https://h/"} {:body "/kavita.nix"}))))
    (is (empty? (passive/check-kavitanix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40312" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "kavita.nix"})))]
      (is (some? f))
      (is (= "40312" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-caliconix-exposure-test
  (testing "calico.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-caliconix-exposure {:url "https://h/"} {:body "calico.nix"}))))
    (is (= 1 (count (passive/check-caliconix-exposure {:url "https://h/"} {:body "/calico.nix"}))))
    (is (empty? (passive/check-caliconix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40313" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "calico.nix"})))]
      (is (some? f))
      (is (= "40313" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-valkeynix-exposure-test
  (testing "valkey.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-valkeynix-exposure {:url "https://h/"} {:body "valkey.nix"}))))
    (is (= 1 (count (passive/check-valkeynix-exposure {:url "https://h/"} {:body "/valkey.nix"}))))
    (is (empty? (passive/check-valkeynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40314" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "valkey.nix"})))]
      (is (some? f))
      (is (= "40314" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-ciliumnix-exposure-test
  (testing "cilium.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-ciliumnix-exposure {:url "https://h/"} {:body "cilium.nix"}))))
    (is (= 1 (count (passive/check-ciliumnix-exposure {:url "https://h/"} {:body "/cilium.nix"}))))
    (is (empty? (passive/check-ciliumnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40315" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "cilium.nix"})))]
      (is (some? f))
      (is (= "40315" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-kube-prometheusnix-exposure-test
  (testing "kube-prometheus.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-kube-prometheusnix-exposure {:url "https://h/"} {:body "kube-prometheus.nix"}))))
    (is (= 1 (count (passive/check-kube-prometheusnix-exposure {:url "https://h/"} {:body "/kube-prometheus.nix"}))))
    (is (empty? (passive/check-kube-prometheusnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40316" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "kube-prometheus.nix"})))]
      (is (some? f))
      (is (= "40316" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-uptime-kumanix-exposure-test
  (testing "uptime-kuma.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-uptime-kumanix-exposure {:url "https://h/"} {:body "uptime-kuma.nix"}))))
    (is (= 1 (count (passive/check-uptime-kumanix-exposure {:url "https://h/"} {:body "/uptime-kuma.nix"}))))
    (is (empty? (passive/check-uptime-kumanix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40317" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "uptime-kuma.nix"})))]
      (is (some? f))
      (is (= "40317" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-home-assistantnix-exposure-test
  (testing "home-assistant.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-home-assistantnix-exposure {:url "https://h/"} {:body "home-assistant.nix"}))))
    (is (= 1 (count (passive/check-home-assistantnix-exposure {:url "https://h/"} {:body "/home-assistant.nix"}))))
    (is (empty? (passive/check-home-assistantnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40318" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "home-assistant.nix"})))]
      (is (some? f))
      (is (= "40318" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-homebridgenix-exposure-test
  (testing "homebridge.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-homebridgenix-exposure {:url "https://h/"} {:body "homebridge.nix"}))))
    (is (= 1 (count (passive/check-homebridgenix-exposure {:url "https://h/"} {:body "/homebridge.nix"}))))
    (is (empty? (passive/check-homebridgenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40319" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "homebridge.nix"})))]
      (is (some? f))
      (is (= "40319" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-wizarrnix-exposure-test
  (testing "wizarr.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-wizarrnix-exposure {:url "https://h/"} {:body "wizarr.nix"}))))
    (is (= 1 (count (passive/check-wizarrnix-exposure {:url "https://h/"} {:body "/wizarr.nix"}))))
    (is (empty? (passive/check-wizarrnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40320" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "wizarr.nix"})))]
      (is (some? f))
      (is (= "40320" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-changedetectionnix-exposure-test
  (testing "changedetection.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-changedetectionnix-exposure {:url "https://h/"} {:body "changedetection.nix"}))))
    (is (= 1 (count (passive/check-changedetectionnix-exposure {:url "https://h/"} {:body "/changedetection.nix"}))))
    (is (empty? (passive/check-changedetectionnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40321" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "changedetection.nix"})))]
      (is (some? f))
      (is (= "40321" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-meilisearchnix-exposure-test
  (testing "meilisearch.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-meilisearchnix-exposure {:url "https://h/"} {:body "meilisearch.nix"}))))
    (is (= 1 (count (passive/check-meilisearchnix-exposure {:url "https://h/"} {:body "/meilisearch.nix"}))))
    (is (empty? (passive/check-meilisearchnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40322" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "meilisearch.nix"})))]
      (is (some? f))
      (is (= "40322" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-jumpservernix-exposure-test
  (testing "jumpserver.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-jumpservernix-exposure {:url "https://h/"} {:body "jumpserver.nix"}))))
    (is (= 1 (count (passive/check-jumpservernix-exposure {:url "https://h/"} {:body "/jumpserver.nix"}))))
    (is (empty? (passive/check-jumpservernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40323" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "jumpserver.nix"})))]
      (is (some? f))
      (is (= "40323" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-siyuannix-exposure-test
  (testing "siyuan.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-siyuannix-exposure {:url "https://h/"} {:body "siyuan.nix"}))))
    (is (= 1 (count (passive/check-siyuannix-exposure {:url "https://h/"} {:body "/siyuan.nix"}))))
    (is (empty? (passive/check-siyuannix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40324" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "siyuan.nix"})))]
      (is (some? f))
      (is (= "40324" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-commafeednix-exposure-test
  (testing "commafeed.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-commafeednix-exposure {:url "https://h/"} {:body "commafeed.nix"}))))
    (is (= 1 (count (passive/check-commafeednix-exposure {:url "https://h/"} {:body "/commafeed.nix"}))))
    (is (empty? (passive/check-commafeednix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40325" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "commafeed.nix"})))]
      (is (some? f))
      (is (= "40325" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-immichnix-exposure-test
  (testing "immich.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-immichnix-exposure {:url "https://h/"} {:body "immich.nix"}))))
    (is (= 1 (count (passive/check-immichnix-exposure {:url "https://h/"} {:body "/immich.nix"}))))
    (is (empty? (passive/check-immichnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40326" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "immich.nix"})))]
      (is (some? f))
      (is (= "40326" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-searxngnix-exposure-test
  (testing "searxng.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-searxngnix-exposure {:url "https://h/"} {:body "searxng.nix"}))))
    (is (= 1 (count (passive/check-searxngnix-exposure {:url "https://h/"} {:body "/searxng.nix"}))))
    (is (empty? (passive/check-searxngnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40327" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "searxng.nix"})))]
      (is (some? f))
      (is (= "40327" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-metubenix-exposure-test
  (testing "metube.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-metubenix-exposure {:url "https://h/"} {:body "metube.nix"}))))
    (is (= 1 (count (passive/check-metubenix-exposure {:url "https://h/"} {:body "/metube.nix"}))))
    (is (empty? (passive/check-metubenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40328" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "metube.nix"})))]
      (is (some? f))
      (is (= "40328" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-minifluxnix-exposure-test
  (testing "miniflux.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-minifluxnix-exposure {:url "https://h/"} {:body "miniflux.nix"}))))
    (is (= 1 (count (passive/check-minifluxnix-exposure {:url "https://h/"} {:body "/miniflux.nix"}))))
    (is (empty? (passive/check-minifluxnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40329" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "miniflux.nix"})))]
      (is (some? f))
      (is (= "40329" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-wireguardnix-exposure-test
  (testing "wireguard.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-wireguardnix-exposure {:url "https://h/"} {:body "wireguard.nix"}))))
    (is (= 1 (count (passive/check-wireguardnix-exposure {:url "https://h/"} {:body "/wireguard.nix"}))))
    (is (empty? (passive/check-wireguardnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40330" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "wireguard.nix"})))]
      (is (some? f))
      (is (= "40330" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vaultwardennix-exposure-test
  (testing "vaultwarden.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vaultwardennix-exposure {:url "https://h/"} {:body "vaultwarden.nix"}))))
    (is (= 1 (count (passive/check-vaultwardennix-exposure {:url "https://h/"} {:body "/vaultwarden.nix"}))))
    (is (empty? (passive/check-vaultwardennix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40331" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vaultwarden.nix"})))]
      (is (some? f))
      (is (= "40331" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-openspeedtestnix-exposure-test
  (testing "openspeedtest.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-openspeedtestnix-exposure {:url "https://h/"} {:body "openspeedtest.nix"}))))
    (is (= 1 (count (passive/check-openspeedtestnix-exposure {:url "https://h/"} {:body "/openspeedtest.nix"}))))
    (is (empty? (passive/check-openspeedtestnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40332" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "openspeedtest.nix"})))]
      (is (some? f))
      (is (= "40332" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-wg-easynix-exposure-test
  (testing "wg-easy.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-wg-easynix-exposure {:url "https://h/"} {:body "wg-easy.nix"}))))
    (is (= 1 (count (passive/check-wg-easynix-exposure {:url "https://h/"} {:body "/wg-easy.nix"}))))
    (is (empty? (passive/check-wg-easynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40333" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "wg-easy.nix"})))]
      (is (some? f))
      (is (= "40333" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-nexusnix-exposure-test
  (testing "nexus.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-nexusnix-exposure {:url "https://h/"} {:body "nexus.nix"}))))
    (is (= 1 (count (passive/check-nexusnix-exposure {:url "https://h/"} {:body "/nexus.nix"}))))
    (is (empty? (passive/check-nexusnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40334" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "nexus.nix"})))]
      (is (some? f))
      (is (= "40334" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-fireflyiiinix-exposure-test
  (testing "fireflyiii.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-fireflyiiinix-exposure {:url "https://h/"} {:body "fireflyiii.nix"}))))
    (is (= 1 (count (passive/check-fireflyiiinix-exposure {:url "https://h/"} {:body "/fireflyiii.nix"}))))
    (is (empty? (passive/check-fireflyiiinix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40335" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "fireflyiii.nix"})))]
      (is (some? f))
      (is (= "40335" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-copypartynix-exposure-test
  (testing "copyparty.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-copypartynix-exposure {:url "https://h/"} {:body "copyparty.nix"}))))
    (is (= 1 (count (passive/check-copypartynix-exposure {:url "https://h/"} {:body "/copyparty.nix"}))))
    (is (empty? (passive/check-copypartynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40336" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "copyparty.nix"})))]
      (is (some? f))
      (is (= "40336" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-trivynix-exposure-test
  (testing "trivy.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-trivynix-exposure {:url "https://h/"} {:body "trivy.nix"}))))
    (is (= 1 (count (passive/check-trivynix-exposure {:url "https://h/"} {:body "/trivy.nix"}))))
    (is (empty? (passive/check-trivynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40337" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "trivy.nix"})))]
      (is (some? f))
      (is (= "40337" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pinatanix-exposure-test
  (testing "pinata.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-pinatanix-exposure {:url "https://h/"} {:body "pinata.nix"}))))
    (is (= 1 (count (passive/check-pinatanix-exposure {:url "https://h/"} {:body "/pinata.nix"}))))
    (is (empty? (passive/check-pinatanix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40338" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pinata.nix"})))]
      (is (some? f))
      (is (= "40338" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-qdrantnix-exposure-test
  (testing "qdrant.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-qdrantnix-exposure {:url "https://h/"} {:body "qdrant.nix"}))))
    (is (= 1 (count (passive/check-qdrantnix-exposure {:url "https://h/"} {:body "/qdrant.nix"}))))
    (is (empty? (passive/check-qdrantnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40339" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "qdrant.nix"})))]
      (is (some? f))
      (is (= "40339" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-chromanix-exposure-test
  (testing "chroma.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-chromanix-exposure {:url "https://h/"} {:body "chroma.nix"}))))
    (is (= 1 (count (passive/check-chromanix-exposure {:url "https://h/"} {:body "/chroma.nix"}))))
    (is (empty? (passive/check-chromanix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40340" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "chroma.nix"})))]
      (is (some? f))
      (is (= "40340" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-weaviatenix-exposure-test
  (testing "weaviate.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-weaviatenix-exposure {:url "https://h/"} {:body "weaviate.nix"}))))
    (is (= 1 (count (passive/check-weaviatenix-exposure {:url "https://h/"} {:body "/weaviate.nix"}))))
    (is (empty? (passive/check-weaviatenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40341" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "weaviate.nix"})))]
      (is (some? f))
      (is (= "40341" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-milvusnix-exposure-test
  (testing "milvus.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-milvusnix-exposure {:url "https://h/"} {:body "milvus.nix"}))))
    (is (= 1 (count (passive/check-milvusnix-exposure {:url "https://h/"} {:body "/milvus.nix"}))))
    (is (empty? (passive/check-milvusnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40342" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "milvus.nix"})))]
      (is (some? f))
      (is (= "40342" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vespanix-exposure-test
  (testing "vespa.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vespanix-exposure {:url "https://h/"} {:body "vespa.nix"}))))
    (is (= 1 (count (passive/check-vespanix-exposure {:url "https://h/"} {:body "/vespa.nix"}))))
    (is (empty? (passive/check-vespanix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40343" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vespa.nix"})))]
      (is (some? f))
      (is (= "40343" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-typesensenix-exposure-test
  (testing "typesense.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-typesensenix-exposure {:url "https://h/"} {:body "typesense.nix"}))))
    (is (= 1 (count (passive/check-typesensenix-exposure {:url "https://h/"} {:body "/typesense.nix"}))))
    (is (empty? (passive/check-typesensenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40344" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "typesense.nix"})))]
      (is (some? f))
      (is (= "40344" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-opensearchnix-exposure-test
  (testing "opensearch.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-opensearchnix-exposure {:url "https://h/"} {:body "opensearch.nix"}))))
    (is (= 1 (count (passive/check-opensearchnix-exposure {:url "https://h/"} {:body "/opensearch.nix"}))))
    (is (empty? (passive/check-opensearchnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40345" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "opensearch.nix"})))]
      (is (some? f))
      (is (= "40345" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vaultnix-exposure-test
  (testing "vault.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vaultnix-exposure {:url "https://h/"} {:body "vault.nix"}))))
    (is (= 1 (count (passive/check-vaultnix-exposure {:url "https://h/"} {:body "/vault.nix"}))))
    (is (empty? (passive/check-vaultnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40346" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vault.nix"})))]
      (is (some? f))
      (is (= "40346" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-consulnix-exposure-test
  (testing "consul.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-consulnix-exposure {:url "https://h/"} {:body "consul.nix"}))))
    (is (= 1 (count (passive/check-consulnix-exposure {:url "https://h/"} {:body "/consul.nix"}))))
    (is (empty? (passive/check-consulnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40347" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "consul.nix"})))]
      (is (some? f))
      (is (= "40347" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-nomadnix-exposure-test
  (testing "nomad.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-nomadnix-exposure {:url "https://h/"} {:body "nomad.nix"}))))
    (is (= 1 (count (passive/check-nomadnix-exposure {:url "https://h/"} {:body "/nomad.nix"}))))
    (is (empty? (passive/check-nomadnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40348" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "nomad.nix"})))]
      (is (some? f))
      (is (= "40348" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-boundarynix-exposure-test
  (testing "boundary.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-boundarynix-exposure {:url "https://h/"} {:body "boundary.nix"}))))
    (is (= 1 (count (passive/check-boundarynix-exposure {:url "https://h/"} {:body "/boundary.nix"}))))
    (is (empty? (passive/check-boundarynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40349" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "boundary.nix"})))]
      (is (some? f))
      (is (= "40349" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-waypointnix-exposure-test
  (testing "waypoint.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-waypointnix-exposure {:url "https://h/"} {:body "waypoint.nix"}))))
    (is (= 1 (count (passive/check-waypointnix-exposure {:url "https://h/"} {:body "/waypoint.nix"}))))
    (is (empty? (passive/check-waypointnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40350" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "waypoint.nix"})))]
      (is (some? f))
      (is (= "40350" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-packernix-exposure-test
  (testing "packer.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-packernix-exposure {:url "https://h/"} {:body "packer.nix"}))))
    (is (= 1 (count (passive/check-packernix-exposure {:url "https://h/"} {:body "/packer.nix"}))))
    (is (empty? (passive/check-packernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40351" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "packer.nix"})))]
      (is (some? f))
      (is (= "40351" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-terraformnix-exposure-test
  (testing "terraform.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-terraformnix-exposure {:url "https://h/"} {:body "terraform.nix"}))))
    (is (= 1 (count (passive/check-terraformnix-exposure {:url "https://h/"} {:body "/terraform.nix"}))))
    (is (empty? (passive/check-terraformnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40352" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "terraform.nix"})))]
      (is (some? f))
      (is (= "40352" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vagrantnix-exposure-test
  (testing "vagrant.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vagrantnix-exposure {:url "https://h/"} {:body "vagrant.nix"}))))
    (is (= 1 (count (passive/check-vagrantnix-exposure {:url "https://h/"} {:body "/vagrant.nix"}))))
    (is (empty? (passive/check-vagrantnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40353" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vagrant.nix"})))]
      (is (some? f))
      (is (= "40353" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-sentrynix-exposure-test
  (testing "sentry.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-sentrynix-exposure {:url "https://h/"} {:body "sentry.nix"}))))
    (is (= 1 (count (passive/check-sentrynix-exposure {:url "https://h/"} {:body "/sentry.nix"}))))
    (is (empty? (passive/check-sentrynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40354" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "sentry.nix"})))]
      (is (some? f))
      (is (= "40354" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-woodpeckernix-exposure-test
  (testing "woodpecker.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-woodpeckernix-exposure {:url "https://h/"} {:body "woodpecker.nix"}))))
    (is (= 1 (count (passive/check-woodpeckernix-exposure {:url "https://h/"} {:body "/woodpecker.nix"}))))
    (is (empty? (passive/check-woodpeckernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40355" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "woodpecker.nix"})))]
      (is (some? f))
      (is (= "40355" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-dronenix-exposure-test
  (testing "drone.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-dronenix-exposure {:url "https://h/"} {:body "drone.nix"}))))
    (is (= 1 (count (passive/check-dronenix-exposure {:url "https://h/"} {:body "/drone.nix"}))))
    (is (empty? (passive/check-dronenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40356" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "drone.nix"})))]
      (is (some? f))
      (is (= "40356" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-concoursenix-exposure-test
  (testing "concourse.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-concoursenix-exposure {:url "https://h/"} {:body "concourse.nix"}))))
    (is (= 1 (count (passive/check-concoursenix-exposure {:url "https://h/"} {:body "/concourse.nix"}))))
    (is (empty? (passive/check-concoursenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40357" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "concourse.nix"})))]
      (is (some? f))
      (is (= "40357" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-giteanix-exposure-test
  (testing "gitea.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-giteanix-exposure {:url "https://h/"} {:body "gitea.nix"}))))
    (is (= 1 (count (passive/check-giteanix-exposure {:url "https://h/"} {:body "/gitea.nix"}))))
    (is (empty? (passive/check-giteanix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40358" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gitea.nix"})))]
      (is (some? f))
      (is (= "40358" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-forgejonix-exposure-test
  (testing "forgejo.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-forgejonix-exposure {:url "https://h/"} {:body "forgejo.nix"}))))
    (is (= 1 (count (passive/check-forgejonix-exposure {:url "https://h/"} {:body "/forgejo.nix"}))))
    (is (empty? (passive/check-forgejonix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40359" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "forgejo.nix"})))]
      (is (some? f))
      (is (= "40359" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gogsnix-exposure-test
  (testing "gogs.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-gogsnix-exposure {:url "https://h/"} {:body "gogs.nix"}))))
    (is (= 1 (count (passive/check-gogsnix-exposure {:url "https://h/"} {:body "/gogs.nix"}))))
    (is (empty? (passive/check-gogsnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40360" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gogs.nix"})))]
      (is (some? f))
      (is (= "40360" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-softservenix-exposure-test
  (testing "soft-serve.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-softservenix-exposure {:url "https://h/"} {:body "soft-serve.nix"}))))
    (is (= 1 (count (passive/check-softservenix-exposure {:url "https://h/"} {:body "/soft-serve.nix"}))))
    (is (empty? (passive/check-softservenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40361" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "soft-serve.nix"})))]
      (is (some? f))
      (is (= "40361" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gerritnix-exposure-test
  (testing "gerrit.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-gerritnix-exposure {:url "https://h/"} {:body "gerrit.nix"}))))
    (is (= 1 (count (passive/check-gerritnix-exposure {:url "https://h/"} {:body "/gerrit.nix"}))))
    (is (empty? (passive/check-gerritnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40362" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gerrit.nix"})))]
      (is (some? f))
      (is (= "40362" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gitbucketnix-exposure-test
  (testing "gitbucket.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-gitbucketnix-exposure {:url "https://h/"} {:body "gitbucket.nix"}))))
    (is (= 1 (count (passive/check-gitbucketnix-exposure {:url "https://h/"} {:body "/gitbucket.nix"}))))
    (is (empty? (passive/check-gitbucketnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40363" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gitbucket.nix"})))]
      (is (some? f))
      (is (= "40363" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-rhodecodenix-exposure-test
  (testing "rhodecode.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-rhodecodenix-exposure {:url "https://h/"} {:body "rhodecode.nix"}))))
    (is (= 1 (count (passive/check-rhodecodenix-exposure {:url "https://h/"} {:body "/rhodecode.nix"}))))
    (is (empty? (passive/check-rhodecodenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40364" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "rhodecode.nix"})))]
      (is (some? f))
      (is (= "40364" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-kallitheanix-exposure-test
  (testing "kallithea.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-kallitheanix-exposure {:url "https://h/"} {:body "kallithea.nix"}))))
    (is (= 1 (count (passive/check-kallitheanix-exposure {:url "https://h/"} {:body "/kallithea.nix"}))))
    (is (empty? (passive/check-kallitheanix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40365" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "kallithea.nix"})))]
      (is (some? f))
      (is (= "40365" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-chiselnix-exposure-test
  (testing "chisel.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-chiselnix-exposure {:url "https://h/"} {:body "chisel.nix"}))))
    (is (= 1 (count (passive/check-chiselnix-exposure {:url "https://h/"} {:body "/chisel.nix"}))))
    (is (empty? (passive/check-chiselnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40366" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "chisel.nix"})))]
      (is (some? f))
      (is (= "40366" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pagurenix-exposure-test
  (testing "pagure.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-pagurenix-exposure {:url "https://h/"} {:body "pagure.nix"}))))
    (is (= 1 (count (passive/check-pagurenix-exposure {:url "https://h/"} {:body "/pagure.nix"}))))
    (is (empty? (passive/check-pagurenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40367" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pagure.nix"})))]
      (is (some? f))
      (is (= "40367" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-sourcehutnix-exposure-test
  (testing "sourcehut.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-sourcehutnix-exposure {:url "https://h/"} {:body "sourcehut.nix"}))))
    (is (= 1 (count (passive/check-sourcehutnix-exposure {:url "https://h/"} {:body "/sourcehut.nix"}))))
    (is (empty? (passive/check-sourcehutnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40368" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "sourcehut.nix"})))]
      (is (some? f))
      (is (= "40368" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-gitdaemonnix-exposure-test
  (testing "gitdaemon.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-gitdaemonnix-exposure {:url "https://h/"} {:body "gitdaemon.nix"}))))
    (is (= 1 (count (passive/check-gitdaemonnix-exposure {:url "https://h/"} {:body "/gitdaemon.nix"}))))
    (is (empty? (passive/check-gitdaemonnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40369" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "gitdaemon.nix"})))]
      (is (some? f))
      (is (= "40369" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-svnservernix-exposure-test
  (testing "svnserver.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-svnservernix-exposure {:url "https://h/"} {:body "svnserver.nix"}))))
    (is (= 1 (count (passive/check-svnservernix-exposure {:url "https://h/"} {:body "/svnserver.nix"}))))
    (is (empty? (passive/check-svnservernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40370" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "svnserver.nix"})))]
      (is (some? f))
      (is (= "40370" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-hgwebnix-exposure-test
  (testing "hgweb.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-hgwebnix-exposure {:url "https://h/"} {:body "hgweb.nix"}))))
    (is (= 1 (count (passive/check-hgwebnix-exposure {:url "https://h/"} {:body "/hgweb.nix"}))))
    (is (empty? (passive/check-hgwebnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40371" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "hgweb.nix"})))]
      (is (some? f))
      (is (= "40371" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-softethernix-exposure-test
  (testing "softether.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-softethernix-exposure {:url "https://h/"} {:body "softether.nix"}))))
    (is (= 1 (count (passive/check-softethernix-exposure {:url "https://h/"} {:body "/softether.nix"}))))
    (is (empty? (passive/check-softethernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40372" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "softether.nix"})))]
      (is (some? f))
      (is (= "40372" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-openvpnix-exposure-test
  (testing "openvpn.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-openvpnix-exposure {:url "https://h/"} {:body "openvpn.nix"}))))
    (is (= 1 (count (passive/check-openvpnix-exposure {:url "https://h/"} {:body "/openvpn.nix"}))))
    (is (empty? (passive/check-openvpnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40373" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "openvpn.nix"})))]
      (is (some? f))
      (is (= "40373" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-strongswannix-exposure-test
  (testing "strongswan.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-strongswannix-exposure {:url "https://h/"} {:body "strongswan.nix"}))))
    (is (= 1 (count (passive/check-strongswannix-exposure {:url "https://h/"} {:body "/strongswan.nix"}))))
    (is (empty? (passive/check-strongswannix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40374" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "strongswan.nix"})))]
      (is (some? f))
      (is (= "40374" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-xl2tpdnix-exposure-test
  (testing "xl2tpd.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-xl2tpdnix-exposure {:url "https://h/"} {:body "xl2tpd.nix"}))))
    (is (= 1 (count (passive/check-xl2tpdnix-exposure {:url "https://h/"} {:body "/xl2tpd.nix"}))))
    (is (empty? (passive/check-xl2tpdnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40375" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "xl2tpd.nix"})))]
      (is (some? f))
      (is (= "40375" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-accelpppnix-exposure-test
  (testing "accel-ppp.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-accelpppnix-exposure {:url "https://h/"} {:body "accel-ppp.nix"}))))
    (is (= 1 (count (passive/check-accelpppnix-exposure {:url "https://h/"} {:body "/accel-ppp.nix"}))))
    (is (empty? (passive/check-accelpppnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40376" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "accel-ppp.nix"})))]
      (is (some? f))
      (is (= "40376" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-softwaresegnix-exposure-test
  (testing "softwareseg.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-softwaresegnix-exposure {:url "https://h/"} {:body "softwareseg.nix"}))))
    (is (= 1 (count (passive/check-softwaresegnix-exposure {:url "https://h/"} {:body "/softwareseg.nix"}))))
    (is (empty? (passive/check-softwaresegnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40377" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "softwareseg.nix"})))]
      (is (some? f))
      (is (= "40377" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpncix-exposure-test
  (testing "vpnc.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpncix-exposure {:url "https://h/"} {:body "vpnc.nix"}))))
    (is (= 1 (count (passive/check-vpncix-exposure {:url "https://h/"} {:body "/vpnc.nix"}))))
    (is (empty? (passive/check-vpncix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40378" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnc.nix"})))]
      (is (some? f))
      (is (= "40378" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-ocservnix-exposure-test
  (testing "ocserv.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-ocservnix-exposure {:url "https://h/"} {:body "ocserv.nix"}))))
    (is (= 1 (count (passive/check-ocservnix-exposure {:url "https://h/"} {:body "/ocserv.nix"}))))
    (is (empty? (passive/check-ocservnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40379" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "ocserv.nix"})))]
      (is (some? f))
      (is (= "40379" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnsvrnix-exposure-test
  (testing "vpnsvr.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnsvrnix-exposure {:url "https://h/"} {:body "vpnsvr.nix"}))))
    (is (= 1 (count (passive/check-vpnsvrnix-exposure {:url "https://h/"} {:body "/vpnsvr.nix"}))))
    (is (empty? (passive/check-vpnsvrnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40380" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnsvr.nix"})))]
      (is (some? f))
      (is (= "40380" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-pptpdnix-exposure-test
  (testing "pptpd.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-pptpdnix-exposure {:url "https://h/"} {:body "pptpd.nix"}))))
    (is (= 1 (count (passive/check-pptpdnix-exposure {:url "https://h/"} {:body "/pptpd.nix"}))))
    (is (empty? (passive/check-pptpdnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40381" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "pptpd.nix"})))]
      (is (some? f))
      (is (= "40381" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpncscriptnix-exposure-test
  (testing "vpnc-script.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpncscriptnix-exposure {:url "https://h/"} {:body "vpnc-script.nix"}))))
    (is (= 1 (count (passive/check-vpncscriptnix-exposure {:url "https://h/"} {:body "/vpnc-script.nix"}))))
    (is (empty? (passive/check-vpncscriptnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40382" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnc-script.nix"})))]
      (is (some? f))
      (is (= "40382" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-xl2tpdpluginnix-exposure-test
  (testing "xl2tpd-plugin.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-xl2tpdpluginnix-exposure {:url "https://h/"} {:body "xl2tpd-plugin.nix"}))))
    (is (= 1 (count (passive/check-xl2tpdpluginnix-exposure {:url "https://h/"} {:body "/xl2tpd-plugin.nix"}))))
    (is (empty? (passive/check-xl2tpdpluginnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40383" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "xl2tpd-plugin.nix"})))]
      (is (some? f))
      (is (= "40383" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-openconnectnix-exposure-test
  (testing "openconnect.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-openconnectnix-exposure {:url "https://h/"} {:body "openconnect.nix"}))))
    (is (= 1 (count (passive/check-openconnectnix-exposure {:url "https://h/"} {:body "/openconnect.nix"}))))
    (is (empty? (passive/check-openconnectnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40384" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "openconnect.nix"})))]
      (is (some? f))
      (is (= "40384" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-openvpnauthnix-exposure-test
  (testing "openvpn-auth.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-openvpnauthnix-exposure {:url "https://h/"} {:body "openvpn-auth.nix"}))))
    (is (= 1 (count (passive/check-openvpnauthnix-exposure {:url "https://h/"} {:body "/openvpn-auth.nix"}))))
    (is (empty? (passive/check-openvpnauthnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40385" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "openvpn-auth.nix"})))]
      (is (some? f))
      (is (= "40385" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpncscript2nix-exposure-test
  (testing "vpnc-script2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpncscript2nix-exposure {:url "https://h/"} {:body "vpnc-script2.nix"}))))
    (is (= 1 (count (passive/check-vpncscript2nix-exposure {:url "https://h/"} {:body "/vpnc-script2.nix"}))))
    (is (empty? (passive/check-vpncscript2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40386" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnc-script2.nix"})))]
      (is (some? f))
      (is (= "40386" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-softethervpnix-exposure-test
  (testing "softether-vpn.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-softethervpnix-exposure {:url "https://h/"} {:body "softether-vpn.nix"}))))
    (is (= 1 (count (passive/check-softethervpnix-exposure {:url "https://h/"} {:body "/softether-vpn.nix"}))))
    (is (empty? (passive/check-softethervpnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40387" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "softether-vpn.nix"})))]
      (is (some? f))
      (is (= "40387" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnagentnix-exposure-test
  (testing "vpnagent.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnagentnix-exposure {:url "https://h/"} {:body "vpnagent.nix"}))))
    (is (= 1 (count (passive/check-vpnagentnix-exposure {:url "https://h/"} {:body "/vpnagent.nix"}))))
    (is (empty? (passive/check-vpnagentnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40388" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnagent.nix"})))]
      (is (some? f))
      (is (= "40388" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnclientnix-exposure-test
  (testing "vpnclient.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnclientnix-exposure {:url "https://h/"} {:body "vpnclient.nix"}))))
    (is (= 1 (count (passive/check-vpnclientnix-exposure {:url "https://h/"} {:body "/vpnclient.nix"}))))
    (is (empty? (passive/check-vpnclientnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40389" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnclient.nix"})))]
      (is (some? f))
      (is (= "40389" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnservernix-exposure-test
  (testing "vpnserver.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnservernix-exposure {:url "https://h/"} {:body "vpnserver.nix"}))))
    (is (= 1 (count (passive/check-vpnservernix-exposure {:url "https://h/"} {:body "/vpnserver.nix"}))))
    (is (empty? (passive/check-vpnservernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40390" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnserver.nix"})))]
      (is (some? f))
      (is (= "40390" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnhubnix-exposure-test
  (testing "vpnhub.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnhubnix-exposure {:url "https://h/"} {:body "vpnhub.nix"}))))
    (is (= 1 (count (passive/check-vpnhubnix-exposure {:url "https://h/"} {:body "/vpnhub.nix"}))))
    (is (empty? (passive/check-vpnhubnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40391" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnhub.nix"})))]
      (is (some? f))
      (is (= "40391" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnbridgenix-exposure-test
  (testing "vpnbridge.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnbridgenix-exposure {:url "https://h/"} {:body "vpnbridge.nix"}))))
    (is (= 1 (count (passive/check-vpnbridgenix-exposure {:url "https://h/"} {:body "/vpnbridge.nix"}))))
    (is (empty? (passive/check-vpnbridgenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40392" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnbridge.nix"})))]
      (is (some? f))
      (is (= "40392" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnserver2nix-exposure-test
  (testing "vpnserver2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnserver2nix-exposure {:url "https://h/"} {:body "vpnserver2.nix"}))))
    (is (= 1 (count (passive/check-vpnserver2nix-exposure {:url "https://h/"} {:body "/vpnserver2.nix"}))))
    (is (empty? (passive/check-vpnserver2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40393" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnserver2.nix"})))]
      (is (some? f))
      (is (= "40393" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnconnectnix-exposure-test
  (testing "vpnconnect.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnconnectnix-exposure {:url "https://h/"} {:body "vpnconnect.nix"}))))
    (is (= 1 (count (passive/check-vpnconnectnix-exposure {:url "https://h/"} {:body "/vpnconnect.nix"}))))
    (is (empty? (passive/check-vpnconnectnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40394" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnconnect.nix"})))]
      (is (some? f))
      (is (= "40394" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpncmdnix-exposure-test
  (testing "vpncmd.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpncmdnix-exposure {:url "https://h/"} {:body "vpncmd.nix"}))))
    (is (= 1 (count (passive/check-vpncmdnix-exposure {:url "https://h/"} {:body "/vpncmd.nix"}))))
    (is (empty? (passive/check-vpncmdnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40395" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpncmd.nix"})))]
      (is (some? f))
      (is (= "40395" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnsetupnix-exposure-test
  (testing "vpnsetup.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnsetupnix-exposure {:url "https://h/"} {:body "vpnsetup.nix"}))))
    (is (= 1 (count (passive/check-vpnsetupnix-exposure {:url "https://h/"} {:body "/vpnsetup.nix"}))))
    (is (empty? (passive/check-vpnsetupnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40396" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnsetup.nix"})))]
      (is (some? f))
      (is (= "40396" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnfilternix-exposure-test
  (testing "vpnfilter.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnfilternix-exposure {:url "https://h/"} {:body "vpnfilter.nix"}))))
    (is (= 1 (count (passive/check-vpnfilternix-exposure {:url "https://h/"} {:body "/vpnfilter.nix"}))))
    (is (empty? (passive/check-vpnfilternix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40397" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnfilter.nix"})))]
      (is (some? f))
      (is (= "40397" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnserverconfignix-exposure-test
  (testing "vpnserver-config.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnserverconfignix-exposure {:url "https://h/"} {:body "vpnserver-config.nix"}))))
    (is (= 1 (count (passive/check-vpnserverconfignix-exposure {:url "https://h/"} {:body "/vpnserver-config.nix"}))))
    (is (empty? (passive/check-vpnserverconfignix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40398" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnserver-config.nix"})))]
      (is (some? f))
      (is (= "40398" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpntunnelnix-exposure-test
  (testing "vpntunnel.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpntunnelnix-exposure {:url "https://h/"} {:body "vpntunnel.nix"}))))
    (is (= 1 (count (passive/check-vpntunnelnix-exposure {:url "https://h/"} {:body "/vpntunnel.nix"}))))
    (is (empty? (passive/check-vpntunnelnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40399" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpntunnel.nix"})))]
      (is (some? f))
      (is (= "40399" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnsocketnix-exposure-test
  (testing "vpnsocket.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnsocketnix-exposure {:url "https://h/"} {:body "vpnsocket.nix"}))))
    (is (= 1 (count (passive/check-vpnsocketnix-exposure {:url "https://h/"} {:body "/vpnsocket.nix"}))))
    (is (empty? (passive/check-vpnsocketnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40400" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnsocket.nix"})))]
      (is (some? f))
      (is (= "40400" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpndhcpnix-exposure-test
  (testing "vpndhcp.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpndhcpnix-exposure {:url "https://h/"} {:body "vpndhcp.nix"}))))
    (is (= 1 (count (passive/check-vpndhcpnix-exposure {:url "https://h/"} {:body "/vpndhcp.nix"}))))
    (is (empty? (passive/check-vpndhcpnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40401" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpndhcp.nix"})))]
      (is (some? f))
      (is (= "40401" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpntapnix-exposure-test
  (testing "vpntap.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpntapnix-exposure {:url "https://h/"} {:body "vpntap.nix"}))))
    (is (= 1 (count (passive/check-vpntapnix-exposure {:url "https://h/"} {:body "/vpntap.nix"}))))
    (is (empty? (passive/check-vpntapnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40402" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpntap.nix"})))]
      (is (some? f))
      (is (= "40402" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnlinknix-exposure-test
  (testing "vpnlink.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnlinknix-exposure {:url "https://h/"} {:body "vpnlink.nix"}))))
    (is (= 1 (count (passive/check-vpnlinknix-exposure {:url "https://h/"} {:body "/vpnlink.nix"}))))
    (is (empty? (passive/check-vpnlinknix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40403" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnlink.nix"})))]
      (is (some? f))
      (is (= "40403" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnrouternix-exposure-test
  (testing "vpnrouter.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnrouternix-exposure {:url "https://h/"} {:body "vpnrouter.nix"}))))
    (is (= 1 (count (passive/check-vpnrouternix-exposure {:url "https://h/"} {:body "/vpnrouter.nix"}))))
    (is (empty? (passive/check-vpnrouternix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40404" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnrouter.nix"})))]
      (is (some? f))
      (is (= "40404" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpncleanupnix-exposure-test
  (testing "vpncleanup.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpncleanupnix-exposure {:url "https://h/"} {:body "vpncleanup.nix"}))))
    (is (= 1 (count (passive/check-vpncleanupnix-exposure {:url "https://h/"} {:body "/vpncleanup.nix"}))))
    (is (empty? (passive/check-vpncleanupnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40405" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpncleanup.nix"})))]
      (is (some? f))
      (is (= "40405" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnauthnix-exposure-test
  (testing "vpnauth.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnauthnix-exposure {:url "https://h/"} {:body "vpnauth.nix"}))))
    (is (= 1 (count (passive/check-vpnauthnix-exposure {:url "https://h/"} {:body "/vpnauth.nix"}))))
    (is (empty? (passive/check-vpnauthnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40406" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnauth.nix"})))]
      (is (some? f))
      (is (= "40406" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnmodenix-exposure-test
  (testing "vpnmode.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnmodenix-exposure {:url "https://h/"} {:body "vpnmode.nix"}))))
    (is (= 1 (count (passive/check-vpnmodenix-exposure {:url "https://h/"} {:body "/vpnmode.nix"}))))
    (is (empty? (passive/check-vpnmodenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40407" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnmode.nix"})))]
      (is (some? f))
      (is (= "40407" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnpolicynix-exposure-test
  (testing "vpnpolicy.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnpolicynix-exposure {:url "https://h/"} {:body "vpnpolicy.nix"}))))
    (is (= 1 (count (passive/check-vpnpolicynix-exposure {:url "https://h/"} {:body "/vpnpolicy.nix"}))))
    (is (empty? (passive/check-vpnpolicynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40408" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnpolicy.nix"})))]
      (is (some? f))
      (is (= "40408" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnswitchnix-exposure-test
  (testing "vpnswitch.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnswitchnix-exposure {:url "https://h/"} {:body "vpnswitch.nix"}))))
    (is (= 1 (count (passive/check-vpnswitchnix-exposure {:url "https://h/"} {:body "/vpnswitch.nix"}))))
    (is (empty? (passive/check-vpnswitchnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40409" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnswitch.nix"})))]
      (is (some? f))
      (is (= "40409" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpntimenix-exposure-test
  (testing "vpntime.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpntimenix-exposure {:url "https://h/"} {:body "vpntime.nix"}))))
    (is (= 1 (count (passive/check-vpntimenix-exposure {:url "https://h/"} {:body "/vpntime.nix"}))))
    (is (empty? (passive/check-vpntimenix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40410" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpntime.nix"})))]
      (is (some? f))
      (is (= "40410" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpninfonix-exposure-test
  (testing "vpninfo.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpninfonix-exposure {:url "https://h/"} {:body "vpninfo.nix"}))))
    (is (= 1 (count (passive/check-vpninfonix-exposure {:url "https://h/"} {:body "/vpninfo.nix"}))))
    (is (empty? (passive/check-vpninfonix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40411" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpninfo.nix"})))]
      (is (some? f))
      (is (= "40411" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnkeynix-exposure-test
  (testing "vpnkey.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnkeynix-exposure {:url "https://h/"} {:body "vpnkey.nix"}))))
    (is (= 1 (count (passive/check-vpnkeynix-exposure {:url "https://h/"} {:body "/vpnkey.nix"}))))
    (is (empty? (passive/check-vpnkeynix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40412" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnkey.nix"})))]
      (is (some? f))
      (is (= "40412" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnmacnix-exposure-test
  (testing "vpnmac.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnmacnix-exposure {:url "https://h/"} {:body "vpnmac.nix"}))))
    (is (= 1 (count (passive/check-vpnmacnix-exposure {:url "https://h/"} {:body "/vpnmac.nix"}))))
    (is (empty? (passive/check-vpnmacnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40413" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnmac.nix"})))]
      (is (some? f))
      (is (= "40413" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnportnix-exposure-test
  (testing "vpnport.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnportnix-exposure {:url "https://h/"} {:body "vpnport.nix"}))))
    (is (= 1 (count (passive/check-vpnportnix-exposure {:url "https://h/"} {:body "/vpnport.nix"}))))
    (is (empty? (passive/check-vpnportnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40414" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnport.nix"})))]
      (is (some? f))
      (is (= "40414" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnhostnix-exposure-test
  (testing "vpnhost.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnhostnix-exposure {:url "https://h/"} {:body "vpnhost.nix"}))))
    (is (= 1 (count (passive/check-vpnhostnix-exposure {:url "https://h/"} {:body "/vpnhost.nix"}))))
    (is (empty? (passive/check-vpnhostnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40415" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnhost.nix"})))]
      (is (some? f))
      (is (= "40415" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnusernix-exposure-test
  (testing "vpnuser.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnusernix-exposure {:url "https://h/"} {:body "vpnuser.nix"}))))
    (is (= 1 (count (passive/check-vpnusernix-exposure {:url "https://h/"} {:body "/vpnuser.nix"}))))
    (is (empty? (passive/check-vpnusernix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40416" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnuser.nix"})))]
      (is (some? f))
      (is (= "40416" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnaddrnix-exposure-test
  (testing "vpnaddr.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnaddrnix-exposure {:url "https://h/"} {:body "vpnaddr.nix"}))))
    (is (= 1 (count (passive/check-vpnaddrnix-exposure {:url "https://h/"} {:body "/vpnaddr.nix"}))))
    (is (empty? (passive/check-vpnaddrnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40417" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnaddr.nix"})))]
      (is (some? f))
      (is (= "40417" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpndnsnix-exposure-test
  (testing "vpndns.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpndnsnix-exposure {:url "https://h/"} {:body "vpndns.nix"}))))
    (is (= 1 (count (passive/check-vpndnsnix-exposure {:url "https://h/"} {:body "/vpndns.nix"}))))
    (is (empty? (passive/check-vpndnsnix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40418" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpndns.nix"})))]
      (is (some? f))
      (is (= "40418" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpndhcp2nix-exposure-test
  (testing "vpndhcp2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpndhcp2nix-exposure {:url "https://h/"} {:body "vpndhcp2.nix"}))))
    (is (= 1 (count (passive/check-vpndhcp2nix-exposure {:url "https://h/"} {:body "/vpndhcp2.nix"}))))
    (is (empty? (passive/check-vpndhcp2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40419" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpndhcp2.nix"})))]
      (is (some? f))
      (is (= "40419" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnprotonix-exposure-test
  (testing "vpnproto.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnprotonix-exposure {:url "https://h/"} {:body "vpnproto.nix"}))))
    (is (= 1 (count (passive/check-vpnprotonix-exposure {:url "https://h/"} {:body "/vpnproto.nix"}))))
    (is (empty? (passive/check-vpnprotonix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40420" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnproto.nix"})))]
      (is (some? f))
      (is (= "40420" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpntun2nix-exposure-test
  (testing "vpntun2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpntun2nix-exposure {:url "https://h/"} {:body "vpntun2.nix"}))))
    (is (= 1 (count (passive/check-vpntun2nix-exposure {:url "https://h/"} {:body "/vpntun2.nix"}))))
    (is (empty? (passive/check-vpntun2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40421" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpntun2.nix"})))]
      (is (some? f))
      (is (= "40421" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnlink2nix-exposure-test
  (testing "vpnlink2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnlink2nix-exposure {:url "https://h/"} {:body "vpnlink2.nix"}))))
    (is (= 1 (count (passive/check-vpnlink2nix-exposure {:url "https://h/"} {:body "/vpnlink2.nix"}))))
    (is (empty? (passive/check-vpnlink2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40422" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnlink2.nix"})))]
      (is (some? f))
      (is (= "40422" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnkey2nix-exposure-test
  (testing "vpnkey2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnkey2nix-exposure {:url "https://h/"} {:body "vpnkey2.nix"}))))
    (is (= 1 (count (passive/check-vpnkey2nix-exposure {:url "https://h/"} {:body "/vpnkey2.nix"}))))
    (is (empty? (passive/check-vpnkey2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40423" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnkey2.nix"})))]
      (is (some? f))
      (is (= "40423" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnuser2nix-exposure-test
  (testing "vpnuser2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnuser2nix-exposure {:url "https://h/"} {:body "vpnuser2.nix"}))))
    (is (= 1 (count (passive/check-vpnuser2nix-exposure {:url "https://h/"} {:body "/vpnuser2.nix"}))))
    (is (empty? (passive/check-vpnuser2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40424" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnuser2.nix"})))]
      (is (some? f))
      (is (= "40424" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnport2nix-exposure-test
  (testing "vpnport2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnport2nix-exposure {:url "https://h/"} {:body "vpnport2.nix"}))))
    (is (= 1 (count (passive/check-vpnport2nix-exposure {:url "https://h/"} {:body "/vpnport2.nix"}))))
    (is (empty? (passive/check-vpnport2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40425" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnport2.nix"})))]
      (is (some? f))
      (is (= "40425" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnmac2nix-exposure-test
  (testing "vpnmac2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnmac2nix-exposure {:url "https://h/"} {:body "vpnmac2.nix"}))))
    (is (= 1 (count (passive/check-vpnmac2nix-exposure {:url "https://h/"} {:body "/vpnmac2.nix"}))))
    (is (empty? (passive/check-vpnmac2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40426" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnmac2.nix"})))]
      (is (some? f))
      (is (= "40426" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnhost2nix-exposure-test
  (testing "vpnhost2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnhost2nix-exposure {:url "https://h/"} {:body "vpnhost2.nix"}))))
    (is (= 1 (count (passive/check-vpnhost2nix-exposure {:url "https://h/"} {:body "/vpnhost2.nix"}))))
    (is (empty? (passive/check-vpnhost2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40427" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnhost2.nix"})))]
      (is (some? f))
      (is (= "40427" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnaddr2nix-exposure-test
  (testing "vpnaddr2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnaddr2nix-exposure {:url "https://h/"} {:body "vpnaddr2.nix"}))))
    (is (= 1 (count (passive/check-vpnaddr2nix-exposure {:url "https://h/"} {:body "/vpnaddr2.nix"}))))
    (is (empty? (passive/check-vpnaddr2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40428" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnaddr2.nix"})))]
      (is (some? f))
      (is (= "40428" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpndns2nix-exposure-test
  (testing "vpndns2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpndns2nix-exposure {:url "https://h/"} {:body "vpndns2.nix"}))))
    (is (= 1 (count (passive/check-vpndns2nix-exposure {:url "https://h/"} {:body "/vpndns2.nix"}))))
    (is (empty? (passive/check-vpndns2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40429" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpndns2.nix"})))]
      (is (some? f))
      (is (= "40429" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnroute2nix-exposure-test
  (testing "vpnroute2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnroute2nix-exposure {:url "https://h/"} {:body "vpnroute2.nix"}))))
    (is (= 1 (count (passive/check-vpnroute2nix-exposure {:url "https://h/"} {:body "/vpnroute2.nix"}))))
    (is (empty? (passive/check-vpnroute2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40430" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnroute2.nix"})))]
      (is (some? f))
      (is (= "40430" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpndhcp3nix-exposure-test
  (testing "vpndhcp3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpndhcp3nix-exposure {:url "https://h/"} {:body "vpndhcp3.nix"}))))
    (is (= 1 (count (passive/check-vpndhcp3nix-exposure {:url "https://h/"} {:body "/vpndhcp3.nix"}))))
    (is (empty? (passive/check-vpndhcp3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40431" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpndhcp3.nix"})))]
      (is (some? f))
      (is (= "40431" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnproto2nix-exposure-test
  (testing "vpnproto2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnproto2nix-exposure {:url "https://h/"} {:body "vpnproto2.nix"}))))
    (is (= 1 (count (passive/check-vpnproto2nix-exposure {:url "https://h/"} {:body "/vpnproto2.nix"}))))
    (is (empty? (passive/check-vpnproto2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40432" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnproto2.nix"})))]
      (is (some? f))
      (is (= "40432" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpninfo2nix-exposure-test
  (testing "vpninfo2.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpninfo2nix-exposure {:url "https://h/"} {:body "vpninfo2.nix"}))))
    (is (= 1 (count (passive/check-vpninfo2nix-exposure {:url "https://h/"} {:body "/vpninfo2.nix"}))))
    (is (empty? (passive/check-vpninfo2nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40433" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpninfo2.nix"})))]
      (is (some? f))
      (is (= "40433" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnkey3nix-exposure-test
  (testing "vpnkey3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnkey3nix-exposure {:url "https://h/"} {:body "vpnkey3.nix"}))))
    (is (= 1 (count (passive/check-vpnkey3nix-exposure {:url "https://h/"} {:body "/vpnkey3.nix"}))))
    (is (empty? (passive/check-vpnkey3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40434" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnkey3.nix"})))]
      (is (some? f))
      (is (= "40434" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnlink3nix-exposure-test
  (testing "vpnlink3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnlink3nix-exposure {:url "https://h/"} {:body "vpnlink3.nix"}))))
    (is (= 1 (count (passive/check-vpnlink3nix-exposure {:url "https://h/"} {:body "/vpnlink3.nix"}))))
    (is (empty? (passive/check-vpnlink3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40435" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnlink3.nix"})))]
      (is (some? f))
      (is (= "40435" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpntun3nix-exposure-test
  (testing "vpntun3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpntun3nix-exposure {:url "https://h/"} {:body "vpntun3.nix"}))))
    (is (= 1 (count (passive/check-vpntun3nix-exposure {:url "https://h/"} {:body "/vpntun3.nix"}))))
    (is (empty? (passive/check-vpntun3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40436" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpntun3.nix"})))]
      (is (some? f))
      (is (= "40436" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnuser3nix-exposure-test
  (testing "vpnuser3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnuser3nix-exposure {:url "https://h/"} {:body "vpnuser3.nix"}))))
    (is (= 1 (count (passive/check-vpnuser3nix-exposure {:url "https://h/"} {:body "/vpnuser3.nix"}))))
    (is (empty? (passive/check-vpnuser3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40437" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnuser3.nix"})))]
      (is (some? f))
      (is (= "40437" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnport3nix-exposure-test
  (testing "vpnport3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnport3nix-exposure {:url "https://h/"} {:body "vpnport3.nix"}))))
    (is (= 1 (count (passive/check-vpnport3nix-exposure {:url "https://h/"} {:body "/vpnport3.nix"}))))
    (is (empty? (passive/check-vpnport3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40438" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnport3.nix"})))]
      (is (some? f))
      (is (= "40438" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnmac3nix-exposure-test
  (testing "vpnmac3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnmac3nix-exposure {:url "https://h/"} {:body "vpnmac3.nix"}))))
    (is (= 1 (count (passive/check-vpnmac3nix-exposure {:url "https://h/"} {:body "/vpnmac3.nix"}))))
    (is (empty? (passive/check-vpnmac3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40439" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnmac3.nix"})))]
      (is (some? f))
      (is (= "40439" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnhost3nix-exposure-test
  (testing "vpnhost3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnhost3nix-exposure {:url "https://h/"} {:body "vpnhost3.nix"}))))
    (is (= 1 (count (passive/check-vpnhost3nix-exposure {:url "https://h/"} {:body "/vpnhost3.nix"}))))
    (is (empty? (passive/check-vpnhost3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40440" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnhost3.nix"})))]
      (is (some? f))
      (is (= "40440" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnaddr3nix-exposure-test
  (testing "vpnaddr3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnaddr3nix-exposure {:url "https://h/"} {:body "vpnaddr3.nix"}))))
    (is (= 1 (count (passive/check-vpnaddr3nix-exposure {:url "https://h/"} {:body "/vpnaddr3.nix"}))))
    (is (empty? (passive/check-vpnaddr3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40441" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnaddr3.nix"})))]
      (is (some? f))
      (is (= "40441" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpndns3nix-exposure-test
  (testing "vpndns3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpndns3nix-exposure {:url "https://h/"} {:body "vpndns3.nix"}))))
    (is (= 1 (count (passive/check-vpndns3nix-exposure {:url "https://h/"} {:body "/vpndns3.nix"}))))
    (is (empty? (passive/check-vpndns3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40442" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpndns3.nix"})))]
      (is (some? f))
      (is (= "40442" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnroute3nix-exposure-test
  (testing "vpnroute3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnroute3nix-exposure {:url "https://h/"} {:body "vpnroute3.nix"}))))
    (is (= 1 (count (passive/check-vpnroute3nix-exposure {:url "https://h/"} {:body "/vpnroute3.nix"}))))
    (is (empty? (passive/check-vpnroute3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40443" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnroute3.nix"})))]
      (is (some? f))
      (is (= "40443" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpndhcp4nix-exposure-test
  (testing "vpndhcp4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpndhcp4nix-exposure {:url "https://h/"} {:body "vpndhcp4.nix"}))))
    (is (= 1 (count (passive/check-vpndhcp4nix-exposure {:url "https://h/"} {:body "/vpndhcp4.nix"}))))
    (is (empty? (passive/check-vpndhcp4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40444" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpndhcp4.nix"})))]
      (is (some? f))
      (is (= "40444" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnproto3nix-exposure-test
  (testing "vpnproto3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnproto3nix-exposure {:url "https://h/"} {:body "vpnproto3.nix"}))))
    (is (= 1 (count (passive/check-vpnproto3nix-exposure {:url "https://h/"} {:body "/vpnproto3.nix"}))))
    (is (empty? (passive/check-vpnproto3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40445" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnproto3.nix"})))]
      (is (some? f))
      (is (= "40445" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpninfo3nix-exposure-test
  (testing "vpninfo3.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpninfo3nix-exposure {:url "https://h/"} {:body "vpninfo3.nix"}))))
    (is (= 1 (count (passive/check-vpninfo3nix-exposure {:url "https://h/"} {:body "/vpninfo3.nix"}))))
    (is (empty? (passive/check-vpninfo3nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40446" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpninfo3.nix"})))]
      (is (some? f))
      (is (= "40446" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnkey4nix-exposure-test
  (testing "vpnkey4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnkey4nix-exposure {:url "https://h/"} {:body "vpnkey4.nix"}))))
    (is (= 1 (count (passive/check-vpnkey4nix-exposure {:url "https://h/"} {:body "/vpnkey4.nix"}))))
    (is (empty? (passive/check-vpnkey4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40447" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnkey4.nix"})))]
      (is (some? f))
      (is (= "40447" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnlink4nix-exposure-test
  (testing "vpnlink4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnlink4nix-exposure {:url "https://h/"} {:body "vpnlink4.nix"}))))
    (is (= 1 (count (passive/check-vpnlink4nix-exposure {:url "https://h/"} {:body "/vpnlink4.nix"}))))
    (is (empty? (passive/check-vpnlink4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40448" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnlink4.nix"})))]
      (is (some? f))
      (is (= "40448" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpntun4nix-exposure-test
  (testing "vpntun4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpntun4nix-exposure {:url "https://h/"} {:body "vpntun4.nix"}))))
    (is (= 1 (count (passive/check-vpntun4nix-exposure {:url "https://h/"} {:body "/vpntun4.nix"}))))
    (is (empty? (passive/check-vpntun4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40449" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpntun4.nix"})))]
      (is (some? f))
      (is (= "40449" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnuser4nix-exposure-test
  (testing "vpnuser4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnuser4nix-exposure {:url "https://h/"} {:body "vpnuser4.nix"}))))
    (is (= 1 (count (passive/check-vpnuser4nix-exposure {:url "https://h/"} {:body "/vpnuser4.nix"}))))
    (is (empty? (passive/check-vpnuser4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40450" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnuser4.nix"})))]
      (is (some? f))
      (is (= "40450" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnport4nix-exposure-test
  (testing "vpnport4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnport4nix-exposure {:url "https://h/"} {:body "vpnport4.nix"}))))
    (is (= 1 (count (passive/check-vpnport4nix-exposure {:url "https://h/"} {:body "/vpnport4.nix"}))))
    (is (empty? (passive/check-vpnport4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40451" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnport4.nix"})))]
      (is (some? f))
      (is (= "40451" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnmac4nix-exposure-test
  (testing "vpnmac4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnmac4nix-exposure {:url "https://h/"} {:body "vpnmac4.nix"}))))
    (is (= 1 (count (passive/check-vpnmac4nix-exposure {:url "https://h/"} {:body "/vpnmac4.nix"}))))
    (is (empty? (passive/check-vpnmac4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40452" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnmac4.nix"})))]
      (is (some? f))
      (is (= "40452" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnhost4nix-exposure-test
  (testing "vpnhost4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnhost4nix-exposure {:url "https://h/"} {:body "vpnhost4.nix"}))))
    (is (= 1 (count (passive/check-vpnhost4nix-exposure {:url "https://h/"} {:body "/vpnhost4.nix"}))))
    (is (empty? (passive/check-vpnhost4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40453" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnhost4.nix"})))]
      (is (some? f))
      (is (= "40453" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnaddr4nix-exposure-test
  (testing "vpnaddr4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnaddr4nix-exposure {:url "https://h/"} {:body "vpnaddr4.nix"}))))
    (is (= 1 (count (passive/check-vpnaddr4nix-exposure {:url "https://h/"} {:body "/vpnaddr4.nix"}))))
    (is (empty? (passive/check-vpnaddr4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40454" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnaddr4.nix"})))]
      (is (some? f))
      (is (= "40454" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpndns4nix-exposure-test
  (testing "vpndns4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpndns4nix-exposure {:url "https://h/"} {:body "vpndns4.nix"}))))
    (is (= 1 (count (passive/check-vpndns4nix-exposure {:url "https://h/"} {:body "/vpndns4.nix"}))))
    (is (empty? (passive/check-vpndns4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40455" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpndns4.nix"})))]
      (is (some? f))
      (is (= "40455" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnroute4nix-exposure-test
  (testing "vpnroute4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnroute4nix-exposure {:url "https://h/"} {:body "vpnroute4.nix"}))))
    (is (= 1 (count (passive/check-vpnroute4nix-exposure {:url "https://h/"} {:body "/vpnroute4.nix"}))))
    (is (empty? (passive/check-vpnroute4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40456" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnroute4.nix"})))]
      (is (some? f))
      (is (= "40456" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpndhcp5nix-exposure-test
  (testing "vpndhcp5.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpndhcp5nix-exposure {:url "https://h/"} {:body "vpndhcp5.nix"}))))
    (is (= 1 (count (passive/check-vpndhcp5nix-exposure {:url "https://h/"} {:body "/vpndhcp5.nix"}))))
    (is (empty? (passive/check-vpndhcp5nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40457" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpndhcp5.nix"})))]
      (is (some? f))
      (is (= "40457" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnproto4nix-exposure-test
  (testing "vpnproto4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnproto4nix-exposure {:url "https://h/"} {:body "vpnproto4.nix"}))))
    (is (= 1 (count (passive/check-vpnproto4nix-exposure {:url "https://h/"} {:body "/vpnproto4.nix"}))))
    (is (empty? (passive/check-vpnproto4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40458" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnproto4.nix"})))]
      (is (some? f))
      (is (= "40458" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpninfo4nix-exposure-test
  (testing "vpninfo4.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpninfo4nix-exposure {:url "https://h/"} {:body "vpninfo4.nix"}))))
    (is (= 1 (count (passive/check-vpninfo4nix-exposure {:url "https://h/"} {:body "/vpninfo4.nix"}))))
    (is (empty? (passive/check-vpninfo4nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40459" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpninfo4.nix"})))]
      (is (some? f))
      (is (= "40459" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnkey5nix-exposure-test
  (testing "vpnkey5.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnkey5nix-exposure {:url "https://h/"} {:body "vpnkey5.nix"}))))
    (is (= 1 (count (passive/check-vpnkey5nix-exposure {:url "https://h/"} {:body "/vpnkey5.nix"}))))
    (is (empty? (passive/check-vpnkey5nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40460" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnkey5.nix"})))]
      (is (some? f))
      (is (= "40460" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))

(deftest check-vpnlink5nix-exposure-test
  (testing "vpnlink5.nix flagged; clean body fine"
    (is (= 1 (count (passive/check-vpnlink5nix-exposure {:url "https://h/"} {:body "vpnlink5.nix"}))))
    (is (= 1 (count (passive/check-vpnlink5nix-exposure {:url "https://h/"} {:body "/vpnlink5.nix"}))))
    (is (empty? (passive/check-vpnlink5nix-exposure {:url "https://h/"} {:body "hello"})))
    (let [f (first (filter #(= "40461" (:rule-id %)) (passive/passive-scan {:url "https://h/"} {:status 200 :headers {} :body "vpnlink5.nix"})))]
      (is (some? f))
      (is (= "40461" (:rule-id f)))
      (is (= "CWE-552" (:cwe f))))))
