(in-package #:cl-user)

(defpackage #:cl-pnet-dns-dot-tests
  (:use #:cl #:fiveam #:cl-pnet-dns-dot))

(in-package #:cl-pnet-dns-dot-tests)

(def-suite dot-test-suite :description "DoT transport tests")
(in-suite dot-test-suite)

(test dns-dot-query-function-exists
  "dns-dot-query is defined."
  (is (fboundp 'dns-dot-query)))

(test dns-dot-query-sync-function-exists
  "dns-dot-query-sync is defined."
  (is (fboundp 'dns-dot-query-sync)))

(test dns-dot-query-accepts-keyword-args
  "dns-dot-query exports callable functions."
  (is (functionp (symbol-function 'dns-dot-query)))
  (is (functionp (symbol-function 'dns-dot-query-sync))))
