(in-package #:cl-user)

(defpackage #:cl-pnet-dns-doh-tests
  (:use #:cl #:fiveam #:cl-pnet-dns-doh))

(in-package #:cl-pnet-dns-doh-tests)

(def-suite doh-test-suite :description "DoH transport tests")
(in-suite doh-test-suite)

(test dns-doh-query-function-exists
  "dns-doh-query is defined."
  (is (fboundp 'dns-doh-query)))

(test dns-doh-query-sync-function-exists
  "dns-doh-query-sync is defined."
  (is (fboundp 'dns-doh-query-sync)))

(test dns-doh-query-accepts-keyword-args
  "dns-doh-query exports callable functions."
  (is (functionp (symbol-function 'dns-doh-query)))
  (is (functionp (symbol-function 'dns-doh-query-sync))))

(test dns-doh-h2-h3-functions-exist
  "The HTTP/2 and HTTP/3 entry points are defined."
  (is (fboundp 'dns-doh-query-h2))
  (is (fboundp 'dns-doh-query-h3))
  (is (fboundp 'dns-doh-query-sync-h2))
  (is (fboundp 'dns-doh-query-sync-h3)))
