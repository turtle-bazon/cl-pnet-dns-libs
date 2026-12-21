(asdf:defsystem #:cl-pnet-dns-plain
  :description "Plain DNS (UDP/TCP) transport for DNS messages."
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :version "0.0.1.0"
  :depends-on (#:cl-pnet)
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "plain")))))