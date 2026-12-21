(asdf:defsystem #:cl-pnet-dns
  :description "DNS message codec and resolver."
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :version "0.0.1.0"
  :depends-on (#:cl-pnet #:cl-pnet-dns-plain #:cl-pnet-dns-dot
                #:cl-pnet-dns-doq #:cl-pnet-dns-doh)
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "message")
                             (:file "api")
                             (:file "plain")
                             (:file "dot")
                             (:file "doq")
                             (:file "doh")))))