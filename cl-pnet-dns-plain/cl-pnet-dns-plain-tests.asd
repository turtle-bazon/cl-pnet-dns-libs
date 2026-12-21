(asdf:defsystem #:cl-pnet-dns-plain-tests
  :description "Tests for cl-pnet-dns-plain"
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :depends-on (#:cl-pnet-dns-plain #:cl-pnet #:cl-pnet-dns #:fiveam)
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "plain-test"))))
  :perform (test-op (op c)
             (unless (uiop:symbol-call
                      :fiveam :run!
                      (uiop:find-symbol* :plain-test-suite :cl-pnet-dns-plain-tests))
               (error "Tests failed for ~A" c))))
