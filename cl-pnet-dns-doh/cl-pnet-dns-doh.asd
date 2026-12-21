(asdf:defsystem #:cl-pnet-dns-doh
  :description "DNS-over-HTTPS (DoH) transport implementation."
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :version "0.0.1.0"
  :depends-on (#:cl-pnet #:cl-pnet-tls #:cl-pnet-quic #:cl-pnet-http3 #:cl-pnet-http1 #:cl-pnet-http2 #:cl-http1-codec #:cl-http2-codec)
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "doh")))))
