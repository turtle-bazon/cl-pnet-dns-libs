(asdf:defsystem #:cl-pnet-dns-doq-tests
  :description "Tests for cl-pnet-dns-doq"
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :depends-on (#:cl-pnet-dns-doq #:cl-pnet #:cl-pnet-quic #:fiveam)
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "doq-test"))))
  :perform (test-op (op c)
             (unless (uiop:symbol-call
                      :fiveam :run!
                      (uiop:find-symbol* :doq-test-suite :cl-pnet-dns-doq-tests))
               (error "Tests failed for ~A" c))))
