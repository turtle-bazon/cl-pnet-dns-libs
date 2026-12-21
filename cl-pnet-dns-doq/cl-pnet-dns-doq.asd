(asdf:defsystem #:cl-pnet-dns-doq
  :description "DNS-over-QUIC (DoQ) transport implementation."
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :version "0.0.1.0"
  :depends-on (#:cl-pnet #:cl-pnet-quic)
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "doq")))))
