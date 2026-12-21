(asdf:defsystem #:cl-pnet-dns-dot-tests
  :description "Tests for cl-pnet-dns-dot"
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :depends-on (#:cl-pnet-dns-dot #:cl-pnet #:cl-pnet-tls #:fiveam)
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "dot-test"))))
  :perform (test-op (op c)
             (unless (uiop:symbol-call
                      :fiveam :run!
                      (uiop:find-symbol* :dot-test-suite :cl-pnet-dns-dot-tests))
               (error "Tests failed for ~A" c))))
