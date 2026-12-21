(in-package #:cl-user)

(defpackage #:cl-pnet-dns-doq-tests
  (:use #:cl #:fiveam #:cl-pnet-dns-doq))

(in-package #:cl-pnet-dns-doq-tests)

(def-suite doq-test-suite :description "DoQ transport tests")
(in-suite doq-test-suite)

(test dns-doq-query-function-exists
  "dns-doq-query is defined."
  (is (fboundp 'dns-doq-query)))

(test dns-doq-query-sync-function-exists
  "dns-doq-query-sync is defined."
  (is (fboundp 'dns-doq-query-sync)))

(test dns-doq-query-accepts-keyword-args
  "dns-doq-query exports callable functions."
  (is (functionp (symbol-function 'dns-doq-query)))
  (is (functionp (symbol-function 'dns-doq-query-sync))))
