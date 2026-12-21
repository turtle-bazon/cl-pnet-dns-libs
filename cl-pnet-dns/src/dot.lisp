(in-package #:cl-pnet-dns)

;;; Adapter from the endpoint registry to the single DoT implementation in
;;; CL-PNET-DNS-DOT.

(defun %dot-transport (endpoint query on-answer on-error)
  (multiple-value-bind (state cancel)
      (cl-pnet-dns-dot:dns-dot-query
       query
       :server (dns-endpoint-host endpoint)
       :port (dns-endpoint-port endpoint)
       :timeout (dns-endpoint-timeout endpoint)
       :verify-mode (if (dns-endpoint-verify endpoint) :peer :none)
       :ca-certificates (dns-endpoint-ca-certificates endpoint)
       :hostname (or (dns-endpoint-server-name endpoint)
                     (dns-endpoint-host endpoint))
       :on-response on-answer
       :on-error on-error)
    (declare (ignore state))
    (or cancel (lambda () nil))))

(register-dns-transport :dot #'%dot-transport)
