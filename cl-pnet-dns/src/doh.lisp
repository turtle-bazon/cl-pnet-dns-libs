(in-package #:cl-pnet-dns)

;;; Adapter from the endpoint registry to the single DoH implementation in
;;; CL-PNET-DNS-DOH.

(defun %doh-transport (endpoint query on-answer on-error)
  (multiple-value-bind (state cancel)
      (cl-pnet-dns-doh:dns-doh-query
       query
       :server (dns-endpoint-host endpoint)
       :port (dns-endpoint-port endpoint)
       :timeout (dns-endpoint-timeout endpoint)
       :path (dns-endpoint-path endpoint)
       :verify-mode (if (dns-endpoint-verify endpoint) :peer :none)
       :ca-certificates (dns-endpoint-ca-certificates endpoint)
       :hostname (or (dns-endpoint-server-name endpoint)
                     (dns-endpoint-host endpoint))
       :protocol (case (dns-endpoint-http-version endpoint)
                   (:2 :h2)
                   (:3 :h3)
                   (otherwise :h1))
       :on-response on-answer
       :on-error on-error)
    (declare (ignore state))
    (or cancel (lambda () nil))))

(register-dns-transport :doh #'%doh-transport)
