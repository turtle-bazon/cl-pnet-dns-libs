(in-package #:cl-pnet-dns-dot)

;;; DoT: RFC 7858. TLS carries the same 2-octet length-prefixed DNS messages
;;; as plain TCP (RFC 1035 4.2.2), so the answer is unframed here and the
;;; caller always receives the bare DNS message.
;;;
;;; This is the single DoT transport implementation.  CL-PNET-DNS adapts it
;;; to the endpoint/transport registry.

(defun %append-octets (a b)
  (let ((out (make-array (+ (length a) (length b))
                         :element-type '(unsigned-byte 8))))
    (replace out a :start1 0)
    (replace out b :start1 (length a))
    out))

(defun %frame (query)
  (let* ((n (length query))
         (out (make-array (+ 2 n) :element-type '(unsigned-byte 8))))
    (setf (aref out 0) (ldb (byte 8 8) n)
          (aref out 1) (ldb (byte 8 0) n))
    (replace out query :start1 2)
    out))

(defun %unframe (buffer)
  (when (>= (length buffer) 2)
    (let ((n (+ (ash (aref buffer 0) 8) (aref buffer 1))))
      (when (>= (length buffer) (+ 2 n))
        (values (subseq buffer 2 (+ 2 n)) (+ 2 n))))))

;;; ---- State ----

(defstruct dot-query-state
  tls-client
  message
  on-response
  on-error
  timer
  delivered-p
  (response-buffer (make-array 0 :element-type '(unsigned-byte 8))))

;;; ---- Helpers ----

(defun %settle (state callback result)
  (unless (dot-query-state-delivered-p state)
    (setf (dot-query-state-delivered-p state) t)
    (let ((timer (dot-query-state-timer state)))
      (when timer
        (setf (dot-query-state-timer state) nil)
        (ignore-errors (cl-pnet:timer-stop timer))))
    (let ((client (dot-query-state-tls-client state)))
      (when client
        (setf (dot-query-state-tls-client state) nil)
        (ignore-errors (cl-pnet-tls-client:tls-client-close client))))
    (when callback
      (funcall callback result))))

(defun %deliver (state response)
  (%settle state (dot-query-state-on-response state) response))

(defun %fail (state condition)
  (%settle state (dot-query-state-on-error state) condition))

(defun %cancel (state)
  (%settle state nil nil))

(defun %start-timeout (state timeout)
  (when (and timeout (plusp timeout)
             (not (dot-query-state-delivered-p state)))
    (setf (dot-query-state-timer state)
          (cl-pnet:timer-start
           (coerce timeout 'double-float)
           0
           (lambda ()
             (%fail state
                    (make-condition 'simple-error
                                    :format-control "DoT query timed out")))))))

;;; ---- Public API ----

(defun dns-dot-query (message &key server (port 853) (timeout 5)
                                  on-response on-error
                                  (verify-mode :peer) (ca-certificates nil)
                                  (hostname nil))
  "Send a DNS MESSAGE over TLS to SERVER:PORT (DoT). Calls ON-RESPONSE with
the response octet vector, or ON-ERROR with a condition. Returns the query
state and, as a second value, a cancellation function."
  (let ((state (make-dot-query-state
                :message message
                :on-response on-response
                :on-error on-error)))
    (let ((client (cl-pnet-tls-client:make-tls-client
                   server port
                   :protocols '(:tls-1.2 :tls-1.3)
                   :alpn '("dot")
                   :verify-mode verify-mode
                   :ca-certificates ca-certificates
                   :hostname (or hostname server)
                   :timeout timeout
                   :on-open (lambda (c alpn)
                              (declare (ignore alpn))
                              (unless (dot-query-state-delivered-p state)
                                (cl-pnet-tls-client:tls-client-send
                                 c (%frame message))))
                   :on-data (lambda (c data)
                              (declare (ignore c))
                              (unless (dot-query-state-delivered-p state)
                                (let ((buffer (dot-query-state-response-buffer
                                               state)))
                                  (setf (dot-query-state-response-buffer state)
                                        (%append-octets buffer data))
                                  (multiple-value-bind (response consumed)
                                      (%unframe
                                       (dot-query-state-response-buffer state))
                                    (declare (ignore consumed))
                                    (when response
                                      (%deliver state response))))))
                   :on-error (lambda (c reason)
                               (declare (ignore c))
                               (%fail state
                                      (make-condition 'simple-error
                                                      :format-control
                                                      "DoT error: ~A"
                                                      :format-arguments
                                                      (list reason))))
                   :on-close (lambda (c reason)
                               (declare (ignore c))
                               (unless (dot-query-state-delivered-p state)
                                 (%fail state
                                        (make-condition 'simple-error
                                                        :format-control
                                                        "DoT closed: ~A"
                                                        :format-arguments
                                                        (list reason))))))))
      (setf (dot-query-state-tls-client state) client)
      (when (null client)
        (%fail state
               (make-condition 'simple-error
                               :format-control "Failed to connect"))))
    (%start-timeout state timeout)
    (values state (lambda () (%cancel state)))))

(defun dns-dot-query-sync (message &key server (port 853) (timeout 5)
                                       (verify-mode :peer)
                                       (ca-certificates nil) (hostname nil))
  "Synchronous wrapper."
  (let ((result nil) (err nil) (done nil))
    (dns-dot-query message :server server :port port :timeout timeout
                   :verify-mode verify-mode :ca-certificates ca-certificates
                   :hostname hostname
                   :on-response (lambda (r) (setf result r done t))
                   :on-error (lambda (e) (setf err e done t)))
    (loop until done do (cl-pnet:event-loop-run-once))
    (if err (error err) result)))
