(defpackage #:cl-pnet-dns
  (:use #:cl)
  (:export
   ;; DNS message types
   #:dns-message
   #:dns-message-id
   #:dns-message-flags
   #:dns-message-questions
   #:dns-message-answers
   #:dns-message-authority
   #:dns-message-additional
   ;; Question/RR types
   #:dns-question
   #:dns-question-name
   #:dns-question-type
   #:dns-question-class
   #:dns-rr
   #:dns-rr-name
   #:dns-rr-type
   #:dns-rr-class
   #:dns-rr-ttl
   #:dns-rr-rdata
   ;; Constants
   #:+dns-type-a+
   #:+dns-type-aaaa+
   #:+dns-type-cname+
   #:+dns-type-mx+
   #:+dns-type-ns+
   #:+dns-type-ptr+
   #:+dns-type-soa+
   #:+dns-type-srv+
   #:+dns-type-txt+
   #:+dns-type-any+
   #:+dns-class-in+
   ;; Codec
   #:encode-dns-message
   #:decode-dns-message
   ;; Transport registry (backward compat)
   #:dns-endpoint
   #:make-dns-endpoint
   #:dns-query-async
   #:dns-request-cancel
   #:register-dns-transport
   #:dns-transport-supported-p
   #:dns-protocol-supported-p
   #:dns-default-port
   #:dns-request
   #:dns-request-cancelled-p
   ;; Helpers
   #:make-dns-query
   #:make-dns-question
   #:make-dns-rr
   #:make-dns-message
   #:extract-addresses
   ;; Name encode/decode
   #:encode-dns-name
   #:decode-dns-name
   ;; Question/RR encode/decode
   #:encode-dns-question
   #:decode-dns-question
   #:encode-dns-rr
   #:decode-dns-rr))