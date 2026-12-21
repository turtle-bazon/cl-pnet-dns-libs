(in-package #:cl-pnet-dns-doq)

;;; DoQ: RFC 9250. One query per client-initiated bidi stream, each message
;;; prefixed with its 2-octet length. The QUIC connection is created per query
;;; here; a pooled connection is a later optimisation and does not change this
;;; contract: the caller receives the bare DNS message.
;;;
;;; This is the single DoQ transport implementation.  CL-PNET-DNS adapts it
;;; to the endpoint/transport registry.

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

(defstruct doq-query-state
  connection
  stream-id
  message
  on-response
  on-error
  timer
  delivered-p)

;;; ---- Helpers ----

(defun %settle (state callback result)
  (unless (doq-query-state-delivered-p state)
    (setf (doq-query-state-delivered-p state) t)
    (let ((timer (doq-query-state-timer state)))
      (when timer
        (setf (doq-query-state-timer state) nil)
        (ignore-errors (cl-pnet:timer-stop timer))))
    (let ((conn (doq-query-state-connection state)))
      (when conn
        (setf (doq-query-state-connection state) nil)
        (ignore-errors (cl-pnet-quic:quic-client-close conn))))
    (when callback
      (funcall callback result))))

(defun %deliver (state response)
  (%settle state (doq-query-state-on-response state) response))

(defun %fail (state condition)
  (%settle state (doq-query-state-on-error state) condition))

(defun %cancel (state)
  (%settle state nil nil))

(defun %start-timeout (state timeout)
  (when (and timeout (plusp timeout)
             (not (doq-query-state-delivered-p state)))
    (setf (doq-query-state-timer state)
          (cl-pnet:timer-start
           (coerce timeout 'double-float)
           0
           (lambda ()
             (%fail state
                    (make-condition 'simple-error
                                    :format-control "DoQ query timed out")))))))

;;; ---- Public API ----

(defun dns-doq-query (message &key server (port 853) (timeout 5)
                                  on-response on-error
                                  (verify nil) (ca-certificates nil)
                                  (server-name nil))
  "Send a DNS MESSAGE over QUIC to SERVER:PORT (DoQ). Calls ON-RESPONSE with
the response octet vector, or ON-ERROR with a condition. Returns the query
state and, as a second value, a cancellation function."
  (let ((state (make-doq-query-state
                :message message
                :on-response on-response
                :on-error on-error)))
    (let ((conn (handler-case
                    (cl-pnet-quic:quic-client-connect
                     server port
                     :alpn '("doq")
                     :server-name (or server-name server))
                  (error (e)
                    (%fail state e)
                    nil))))
      (if (null conn)
          (unless (doq-query-state-delivered-p state)
            (%fail state
                   (make-condition 'simple-error
                                   :format-control "Failed to connect")))
          (progn
            (setf (doq-query-state-connection state) conn
                  (doq-query-state-stream-id state) 0)
            (when ca-certificates
              (setf (cl-pnet-quic:quic-connection-trust-store conn)
                    (if (listp ca-certificates)
                        ca-certificates
                        (list ca-certificates))))
            (setf (cl-pnet-quic:quic-connection-allow-untrusted conn)
                  (not verify))
            (setf (cl-pnet-quic:quic-connection-stream-complete-callback conn)
                  (lambda (c sid data)
                    (declare (ignore c))
                    (when (and (not (doq-query-state-delivered-p state))
                               (= sid
                                  (doq-query-state-stream-id state)))
                      (multiple-value-bind (response consumed)
                          (%unframe data)
                        (declare (ignore consumed))
                        (if response
                            (%deliver state response)
                            (%fail
                             state
                             (make-condition
                              'simple-error
                              :format-control
                              "Malformed DoQ response")))))))
            (cl-pnet-quic:quic-client-send-data
             conn 0 (%frame message) :fin t))))
    (%start-timeout state timeout)
    (values state (lambda () (%cancel state)))))

(defun dns-doq-query-sync (message &key server (port 853) (timeout 5)
                                       (verify nil) (ca-certificates nil)
                                       (server-name nil))
  "Synchronous wrapper."
  (let ((result nil) (err nil) (done nil))
    (dns-doq-query message :server server :port port :timeout timeout
                   :verify verify :ca-certificates ca-certificates
                   :server-name server-name
                   :on-response (lambda (r) (setf result r done t))
                   :on-error (lambda (e) (setf err e done t)))
    (loop until done do (cl-pnet:event-loop-run-once))
    (if err (error err) result)))
