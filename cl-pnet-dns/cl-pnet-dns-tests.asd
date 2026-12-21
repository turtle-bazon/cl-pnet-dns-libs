(asdf:defsystem #:cl-pnet-dns-tests
  :description "Tests for cl-pnet-dns"
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :depends-on (#:cl-pnet-dns #:fiveam)
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "dns-test"))))
  :perform (test-op (op c)
             (unless (uiop:symbol-call
                      :fiveam :run!
                      (uiop:find-symbol* :dns-test-suite :cl-pnet-dns-tests))
               (error "Tests failed for ~A" c))))
