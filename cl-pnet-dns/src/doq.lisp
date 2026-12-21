(in-package #:cl-pnet-dns)

;;; Adapter from the endpoint registry to the single DoQ implementation in
;;; CL-PNET-DNS-DOQ.

(defun %doq-transport (endpoint query on-answer on-error)
  (multiple-value-bind (state cancel)
      (cl-pnet-dns-doq:dns-doq-query
       query
       :server (dns-endpoint-host endpoint)
       :port (dns-endpoint-port endpoint)
       :timeout (dns-endpoint-timeout endpoint)
       :verify (dns-endpoint-verify endpoint)
       :ca-certificates (dns-endpoint-ca-certificates endpoint)
       :server-name (or (dns-endpoint-server-name endpoint)
                        (dns-endpoint-host endpoint))
       :on-response on-answer
       :on-error on-error)
    (declare (ignore state))
    (or cancel (lambda () nil))))

(register-dns-transport :doq #'%doq-transport)
