(in-package #:cl-pnet-dns)

;;; ============================================================
;;; Endpoints and the transport registry
;;;
;;; A transport is a function of (ENDPOINT QUERY ON-ANSWER ON-ERROR) that
;;; returns a cancel thunk (or NIL). It owns all protocol framing; what it
;;; hands ON-ANSWER is the plain DNS message - never a length prefix, never
;;; an HTTP entity.
;;;
;;; Each protocol transport is implemented once, in its own system
;;; (cl-pnet-dns-plain, -dot, -doq, -doh).  This system combines them and
;;; adapts their public query functions to the unified endpoint API, so a
;;; deployment can load either one protocol system or all of them through
;;; CL-PNET-DNS.

(defstruct (dns-endpoint (:constructor %make-dns-endpoint))
  (protocol :udp :type keyword)
  (host "127.0.0.1" :type string)
  (port nil :type (or null integer))
  (server-name nil :type (or null string))
  (path "/dns-query" :type string)
  (verify t)
  ;; NIL means the system CA store (CL-SSL.X509:MAKE-DEFAULT-CA-STORE, which
  ;; reads Debian's /etc/ssl/certs/ca-certificates.crt and the other usual
  ;; bundles). A pathname, a list of pathnames, or a cl-ssl.x509 ca-store
  ;; overrides it.
  (ca-certificates nil)
  ;; DoH only: the upstream HTTP version - :1.1 (over TLS, the default),
  ;; :2 (HTTP/2) or :3 (HTTP/3 over QUIC). RFC 8484 defines DoH over
  ;; HTTP/2 and HTTP/3; :1.1 is the compatibility fallback.
  (http-version :1.1 :type (member :1.1 :2 :3))
  (timeout 5 :type (or null real)))

(defun dns-default-port (protocol)
  "The well-known port for PROTOCOL (RFC 1035, 7858, 8484 and 9250)."
  (case protocol
    (:udp 53) (:tcp 53) (:dot 853) (:doh 443) (:doq 853)
    (t (error "CL-PNET-DNS: unknown protocol ~S" protocol))))

(defun make-dns-endpoint (&key (protocol :udp) (host "127.0.0.1") port
                               server-name (path "/dns-query") (verify t)
                               ca-certificates (http-version :1.1) (timeout 5))
  "Describe an upstream DNS resolver at HOST (an IP address or hostname).
PROTOCOL defaults to :UDP, plain DNS on port 53: the plain transport uses UDP
first and retries over TCP when a response is truncated (RFC 1123 6.1.3.2,
RFC 7766 6.2.3).  :TCP forces TCP.  :DOT, :DOH and :DOQ select the encrypted
DNS protocols on their standard ports.  PORT defaults to the protocol's
well-known port. SERVER-NAME is the TLS server name (SNI / DoH Host); it
defaults to HOST with the secure protocols."
  (unless (member protocol '(:udp :tcp :dot :doh :doq))
    (error "CL-PNET-DNS: unknown protocol ~S" protocol))
  (%make-dns-endpoint :protocol protocol
                      :host host
                      :port (or port (dns-default-port protocol))
                      :server-name (or server-name
                                       (and (member protocol '(:dot :doh :doq))
                                            host))
                      :path path
                      :verify verify
                      :ca-certificates ca-certificates
                      :http-version http-version
                      :timeout timeout))

(defvar *dns-transports* (make-hash-table :test 'eq)
  "Protocol keyword -> (ENDPOINT QUERY ON-ANSWER ON-ERROR) => cancel-thunk.")

(defun register-dns-transport (protocol function)
  "Install FUNCTION as the transport for PROTOCOL."
  (setf (gethash protocol *dns-transports*) function)
  protocol)

(defun dns-transport-supported-p (protocol)
  (not (null (gethash protocol *dns-transports*))))

(defun dns-protocol-supported-p (protocol)
  (dns-transport-supported-p protocol))

(defstruct (dns-request (:constructor %make-dns-request))
  ;; The slot is named so its accessor does not collide with the public
  ;; DNS-REQUEST-CANCEL function: a DEFSTRUCT accessor and a DEFUN of the same
  ;; name would clobber each other.
  (cancel-function nil :type (or null function))
  (cancelled nil))

(defun dns-request-cancelled-p (request)
  "True when REQUEST has been cancelled."
  (dns-request-cancelled request))

(defun dns-request-cancel (request)
  "Cancel REQUEST. The answer callback is not called afterwards. Safe to call
more than once and safe to call after the answer arrived."
  (when (and request (not (dns-request-cancelled-p request)))
    (setf (dns-request-cancelled request) t)
    (let ((cancel (dns-request-cancel-function request)))
      (when cancel
        (handler-case (funcall cancel) (error () nil)))))
  (values))

(defun dns-query-async (endpoint query &key on-answer on-error)
  "Send the plain DNS message QUERY to ENDPOINT and call ON-ANSWER with the
plain DNS message that comes back, unwrapped from the transport.

Returns a DNS-REQUEST, or NIL when the endpoint's transport is not loaded or
the request could not be started. ON-ERROR is called with a condition or a
keyword when the exchange fails before an answer arrives. Both callbacks run
on the event loop; neither blocks."
  (let ((transport (gethash (dns-endpoint-protocol endpoint) *dns-transports*)))
    (if (null transport)
        (progn
          (when on-error
            (funcall on-error
                     (list :unsupported-protocol
                           (dns-endpoint-protocol endpoint))))
          nil)
        (let* ((request (%make-dns-request))
               (cancel (funcall transport endpoint query
                                (lambda (answer)
                                  (unless (dns-request-cancelled-p request)
                                    (when on-answer (funcall on-answer answer))))
                                (lambda (reason)
                                  (unless (dns-request-cancelled-p request)
                                    (when on-error (funcall on-error reason)))))))
          (setf (dns-request-cancel-function request) cancel)
          request))))

