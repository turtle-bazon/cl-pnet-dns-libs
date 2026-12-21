(in-package #:cl-pnet-dns)

;;; ---- Constants ----

(defconstant +dns-type-a+ 1)
(defconstant +dns-type-ns+ 2)
(defconstant +dns-type-cname+ 5)
(defconstant +dns-type-soa+ 6)
(defconstant +dns-type-ptr+ 12)
(defconstant +dns-type-mx+ 15)
(defconstant +dns-type-txt+ 16)
(defconstant +dns-type-aaaa+ 28)
(defconstant +dns-type-srv+ 33)
(defconstant +dns-type-any+ 255)

(defconstant +dns-class-in+ 1)

;;; ---- Data types ----

(defstruct (dns-question (:constructor %make-dns-question))
  (name "" :type string)
  (type +dns-type-a+ :type (integer 0 65535))
  (class +dns-class-in+ :type (integer 0 65535)))

(defun make-dns-question (&key (name "") (type +dns-type-a+) (class +dns-class-in+))
  (%make-dns-question :name name :type type :class class))

(defstruct (dns-rr (:constructor %make-dns-rr))
  (name "" :type string)
  (type 0 :type (integer 0 65535))
  (class +dns-class-in+ :type (integer 0 65535))
  (ttl 0 :type (integer 0 *))
  (rdata nil))

(defun make-dns-rr (&key (name "") (type 0) (class +dns-class-in+) (ttl 0) (rdata nil))
  (%make-dns-rr :name name :type type :class class :ttl ttl :rdata rdata))

(defstruct (dns-message (:constructor %make-dns-message))
  (id 0 :type (integer 0 65535))
  (flags 0 :type (integer 0 65535))
  (questions nil)
  (answers nil)
  (authority nil)
  (additional nil))

(defun make-dns-message (&key (id 0) (flags 0) (questions nil) (answers nil)
                           (authority nil) (additional nil))
  (%make-dns-message :id id :flags flags :questions questions :answers answers
                     :authority authority :additional additional))

;;; ---- Name encoding/decoding ----

(defun split-string (str delim)
  "Split STR by DELIM char."
  (let ((result nil) (start 0))
    (loop for i from 0 below (length str)
          when (char= (char str i) delim)
          do (push (subseq str start i) result)
             (setf start (1+ i)))
    (push (subseq str start) result)
    (nreverse result)))

(defun encode-dns-name (name &optional (stream nil) (compression-map nil))
  "Encode a DNS name. Returns octet vector or writes to STREAM."
  (declare (ignore compression-map))
  (let ((result (make-array 0 :element-type '(unsigned-byte 8) :fill-pointer t :adjustable t)))
    (when (and name (stringp name) (> (length name) 0))
      (let ((labels (split-string name #\.)))
        (dolist (label labels)
          (let ((len (length label)))
            (when (> len 63) (error "Label too long: ~A" label))
            (vector-push-extend len result)
            (loop for c across label do (vector-push-extend (char-code c) result)))))
    (vector-push-extend 0 result)
    (if stream
        (progn (loop for b across result do (write-byte b stream)) result)
        (coerce result '(simple-array (unsigned-byte 8) (*)))))))

(defun decode-dns-name (octets start &optional (end nil))
  "Decode a DNS name from OCTETS starting at START. Returns (values name consumed-bytes)."
  (let* ((end (or end (length octets)))
         (result nil)
         (pos start)
         (consumed 0)
         (jumped nil))
    (loop
      (when (>= pos end) (return))
      (let ((len (aref octets pos)))
        (cond
          ((= (logand len #xC0) #xC0)
           (when (> (+ pos 2) end) (return))
           (let ((ptr (+ (* (logand (aref octets pos) #x3F) 256) (aref octets (1+ pos)))))
             (unless jumped (setf consumed (- (+ pos 2) start)))
             (setf jumped t)
             (setf pos ptr)))
          ((zerop len)
           (unless jumped (setf consumed (- (+ pos 1) start)))
           (return))
          (t
           (when (> (+ pos 1 len) end) (return))
           (push (map 'string #'code-char (subseq octets (1+ pos) (+ 1 pos len))) result)
           (setf pos (+ pos 1 len))))))
    (values (format nil "~{~A~^.~}" (nreverse result)) consumed)))

;;; ---- Encoding ----

(defun encode-dns-question (q &optional (stream nil))
  (let ((result (make-array 0 :element-type '(unsigned-byte 8) :fill-pointer t :adjustable t)))
    (let ((name-octets (encode-dns-name (dns-question-name q))))
      (loop for b across name-octets do (vector-push-extend b result)))
    (let ((qtype (dns-question-type q)))
      (vector-push-extend (ldb (byte 8 8) qtype) result)
      (vector-push-extend (ldb (byte 8 0) qtype) result))
    (let ((qclass (dns-question-class q)))
      (vector-push-extend (ldb (byte 8 8) qclass) result)
      (vector-push-extend (ldb (byte 8 0) qclass) result))
    (if stream
        (progn (loop for b across result do (write-byte b stream)) result)
        (coerce result '(simple-array (unsigned-byte 8) (*))))))

(defun encode-dns-rr (rr &optional (stream nil))
  (let ((result (make-array 0 :element-type '(unsigned-byte 8) :fill-pointer t :adjustable t)))
    (let ((name-octets (encode-dns-name (dns-rr-name rr))))
      (loop for b across name-octets do (vector-push-extend b result)))
    (let ((rtype (dns-rr-type rr)))
      (vector-push-extend (ldb (byte 8 8) rtype) result)
      (vector-push-extend (ldb (byte 8 0) rtype) result))
    (let ((rclass (dns-rr-class rr)))
      (vector-push-extend (ldb (byte 8 8) rclass) result)
      (vector-push-extend (ldb (byte 8 0) rclass) result))
    (let ((ttl (dns-rr-ttl rr)))
      (vector-push-extend (ldb (byte 8 24) ttl) result)
      (vector-push-extend (ldb (byte 8 16) ttl) result)
      (vector-push-extend (ldb (byte 8 8) ttl) result)
      (vector-push-extend (ldb (byte 8 0) ttl) result))
    (let ((rdata (dns-rr-rdata rr)))
      (cond
        ((null rdata)
         (vector-push-extend 0 result)
         (vector-push-extend 0 result))
        (t
         (let ((len (length rdata)))
           (vector-push-extend (ldb (byte 8 8) len) result)
           (vector-push-extend (ldb (byte 8 0) len) result)
           (loop for b across rdata do (vector-push-extend b result))))))
    (if stream
        (progn (loop for b across result do (write-byte b stream)) result)
        (coerce result '(simple-array (unsigned-byte 8) (*))))))

(defun encode-dns-message (msg &optional (stream nil))
  "Encode a DNS message to octets."
  (let ((result (make-array 0 :element-type '(unsigned-byte 8) :fill-pointer t :adjustable t)))
    (let ((id (dns-message-id msg)))
      (vector-push-extend (ldb (byte 8 8) id) result)
      (vector-push-extend (ldb (byte 8 0) id) result))
    (let ((flags (dns-message-flags msg)))
      (vector-push-extend (ldb (byte 8 8) flags) result)
      (vector-push-extend (ldb (byte 8 0) flags) result))
    (dolist (section (list (dns-message-questions msg)
                           (dns-message-answers msg)
                           (dns-message-authority msg)
                           (dns-message-additional msg)))
      (let ((n (length section)))
        (vector-push-extend (ldb (byte 8 8) n) result)
        (vector-push-extend (ldb (byte 8 0) n) result)))
    (dolist (q (dns-message-questions msg))
      (let ((qbytes (encode-dns-question q)))
        (loop for b across qbytes do (vector-push-extend b result))))
    (dolist (rr (dns-message-answers msg))
      (let ((rrbytes (encode-dns-rr rr)))
        (loop for b across rrbytes do (vector-push-extend b result))))
    (dolist (rr (dns-message-authority msg))
      (let ((rrbytes (encode-dns-rr rr)))
        (loop for b across rrbytes do (vector-push-extend b result))))
    (dolist (rr (dns-message-additional msg))
      (let ((rrbytes (encode-dns-rr rr)))
        (loop for b across rrbytes do (vector-push-extend b result))))
    (if stream
        (progn (loop for b across result do (write-byte b stream)) result)
        (coerce result '(simple-array (unsigned-byte 8) (*))))))

;;; ---- Decoding ----

(defun decode-dns-question (octets pos end)
  "Decode a question. Returns (values question new-pos)."
  (multiple-value-bind (name consumed) (decode-dns-name octets pos end)
    (when (null consumed) (return-from decode-dns-question (values nil pos)))
    (let ((p (+ pos consumed)))
      (when (> (+ p 4) end) (return-from decode-dns-question (values nil pos)))
      (let ((qtype (+ (* (aref octets p) 256) (aref octets (1+ p))))
            (qclass (+ (* (aref octets (+ p 2)) 256) (aref octets (+ p 3)))))
        (values (make-dns-question :name name :type qtype :class qclass) (+ p 4))))))

(defun decode-dns-rr (octets pos end)
  "Decode a resource record. Returns (values rr new-pos)."
  (multiple-value-bind (name consumed) (decode-dns-name octets pos end)
    (when (null consumed) (return-from decode-dns-rr (values nil pos)))
    (let ((p (+ pos consumed)))
      (when (> (+ p 10) end) (return-from decode-dns-rr (values nil pos)))
      (let ((rtype (+ (* (aref octets p) 256) (aref octets (1+ p))))
            (rclass (+ (* (aref octets (+ p 2)) 256) (aref octets (+ p 3))))
            (ttl (+ (* (aref octets (+ p 4)) 16777216)
                    (* (aref octets (+ p 5)) 65536)
                    (* (aref octets (+ p 6)) 256)
                    (aref octets (+ p 7))))
            (rdlength (+ (* (aref octets (+ p 8)) 256) (aref octets (+ p 9))))
            (rdata-start (+ p 10)))
        (when (> (+ rdata-start rdlength) end) (return-from decode-dns-rr (values nil pos)))
        (let ((rdata (subseq octets rdata-start (+ rdata-start rdlength))))
          (values (make-dns-rr :name name :type rtype :class rclass :ttl ttl :rdata rdata)
                  (+ rdata-start rdlength)))))))

(defun decode-dns-message (octets &key (start 0) (end nil))
  "Decode a DNS message from OCTETS."
  (let* ((end (or end (length octets)))
         (pos start))
    (when (< (- end pos) 12) (return-from decode-dns-message nil))
    (let* ((id (+ (* (aref octets pos) 256) (aref octets (1+ pos))))
           (flags (+ (* (aref octets (+ pos 2)) 256) (aref octets (+ pos 3))))
           (qdcount (+ (* (aref octets (+ pos 4)) 256) (aref octets (+ pos 5))))
           (ancount (+ (* (aref octets (+ pos 6)) 256) (aref octets (+ pos 7))))
           (nscount (+ (* (aref octets (+ pos 8)) 256) (aref octets (+ pos 9))))
           (arcount (+ (* (aref octets (+ pos 10)) 256) (aref octets (+ pos 11))))
           (msg (make-dns-message :id id :flags flags)))
      (setf pos (+ pos 12))
      (dotimes (i qdcount)
        (multiple-value-bind (q new-pos) (decode-dns-question octets pos end)
          (when (null q) (return))
          (push q (dns-message-questions msg))
          (setf pos new-pos)))
      (setf (dns-message-questions msg) (nreverse (dns-message-questions msg)))
      (dotimes (i ancount)
        (multiple-value-bind (rr new-pos) (decode-dns-rr octets pos end)
          (when (null rr) (return))
          (push rr (dns-message-answers msg))
          (setf pos new-pos)))
      (setf (dns-message-answers msg) (nreverse (dns-message-answers msg)))
      (dotimes (i nscount)
        (multiple-value-bind (rr new-pos) (decode-dns-rr octets pos end)
          (when (null rr) (return))
          (push rr (dns-message-authority msg))
          (setf pos new-pos)))
      (setf (dns-message-authority msg) (nreverse (dns-message-authority msg)))
      (dotimes (i arcount)
        (multiple-value-bind (rr new-pos) (decode-dns-rr octets pos end)
          (when (null rr) (return))
          (push rr (dns-message-additional msg))
          (setf pos new-pos)))
      (setf (dns-message-additional msg) (nreverse (dns-message-additional msg)))
      msg)))

;;; ---- Helpers ----

(defun make-dns-query (name &key (type +dns-type-a+) (class +dns-class-in+) (id 0) (rd t))
  "Build a DNS query message for NAME."
  (let ((flags (if rd #x0100 0)))
    (make-dns-message
     :id id
     :flags flags
     :questions (list (make-dns-question :name name :type type :class class)))))

(defun extract-addresses (msg &key (type +dns-type-a+))
  "Extract IP addresses from a DNS response message's answers."
  (let ((result nil))
    (dolist (rr (dns-message-answers msg))
      (when (= (dns-rr-type rr) type)
        (push (dns-rr-rdata rr) result)))
    (nreverse result)))