(asdf:defsystem #:cl-pnet-dns-doh-tests
  :description "Tests for cl-pnet-dns-doh"
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :depends-on (#:cl-pnet-dns-doh #:cl-pnet #:cl-pnet-tls #:cl-http1-codec #:fiveam)
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "doh-test"))))
  :perform (test-op (op c)
             (unless (uiop:symbol-call
                      :fiveam :run!
                      (uiop:find-symbol* :doh-test-suite :cl-pnet-dns-doh-tests))
               (error "Tests failed for ~A" c))))
