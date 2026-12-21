(in-package #:cl-pnet-dns)

;;; Adapter from the endpoint registry to the single plain-DNS
;;; implementation in CL-PNET-DNS-PLAIN.

(defun %plain-transport (endpoint query on-answer on-error)
  (multiple-value-bind (state cancel)
      (cl-pnet-dns-plain:dns-plain-query
       query
       :server (dns-endpoint-host endpoint)
       :port (dns-endpoint-port endpoint)
       :timeout (dns-endpoint-timeout endpoint)
       :protocol (dns-endpoint-protocol endpoint)
       :on-response on-answer
       :on-error on-error)
    (declare (ignore state))
    (or cancel (lambda () nil))))

(register-dns-transport :udp #'%plain-transport)
(register-dns-transport :tcp #'%plain-transport)
