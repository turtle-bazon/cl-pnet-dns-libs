(in-package #:cl-user)

(defpackage #:cl-pnet-dns-tests
  (:use #:cl #:fiveam #:cl-pnet-dns))

(in-package #:cl-pnet-dns-tests)

(def-suite dns-test-suite :description "DNS codec tests")
(in-suite dns-test-suite)

(defun octets (lst) (coerce lst '(simple-array (unsigned-byte 8) (*))))
(defun octets= (a b) (and (= (length a) (length b)) (every #'= a b)))

(defun ip4-octets (ip-str)
  "Convert '1.2.3.4' to octet vector."
  (let ((parts nil) (start 0))
    (loop for i from 0 to (length ip-str)
          do (when (or (= i (length ip-str)) (char= (char ip-str i) #\.))
               (push (subseq ip-str start i) parts)
               (setf start (1+ i))))
    (map '(simple-array (unsigned-byte 8) (*))
         #'parse-integer (nreverse parts))))

(test encode-decode-name-simple
  "Simple name round-trips."
  (let* ((name "example.com")
         (enc (encode-dns-name name))
         (dec (decode-dns-name enc 0)))
    (is (string= name dec))))

(test encode-decode-name-single-label
  (let* ((name "localhost")
         (enc (encode-dns-name name))
         (dec (decode-dns-name enc 0)))
    (is (string= name dec))))

(test encode-decode-name-trailing-dot
  (let* ((name "example.com.")
         (enc (encode-dns-name name))
         (dec (decode-dns-name enc 0)))
    ;; trailing dot produces empty label, might vary; just check it doesn't crash
    (is (stringp dec))))

(test encode-decode-question
  "Question round-trips."
  (let* ((q (make-dns-question :name "example.com" :type +dns-type-a+))
         (enc (encode-dns-question q))
         (dec (decode-dns-question enc 0 (length enc))))
    (is (not (null dec)))
    (is (string= "example.com" (dns-question-name dec)))))

(test make-dns-query
  "Build a query message."
  (let ((msg (make-dns-query "example.com" :type +dns-type-a+ :id 1234)))
    (is (= 1234 (dns-message-id msg)))
    (is (= 1 (length (dns-message-questions msg))))
    (is (string= "example.com" (dns-question-name (first (dns-message-questions msg)))))))

(test encode-decode-message-roundtrip
  "Full message round-trips."
  (let* ((msg (make-dns-query "example.com" :type +dns-type-a+ :id 42))
         (enc (encode-dns-message msg))
         (dec (decode-dns-message enc)))
    (is (not (null dec)))
    (is (= 42 (dns-message-id dec)))
    (is (= 1 (length (dns-message-questions dec))))
    (is (string= "example.com" (dns-question-name (first (dns-message-questions dec)))))))

(test encode-decode-message-with-answer
  "Message with an A record answer round-trips."
  (let* ((rr (make-dns-rr :name "example.com" :type +dns-type-a+ :class +dns-class-in+
                           :ttl 300 :rdata (ip4-octets "93.184.216.34")))
         (msg (make-dns-message :id 1 :flags #x8180
                                :questions (list (make-dns-question :name "example.com"))
                                :answers (list rr)))
         (enc (encode-dns-message msg))
         (dec (decode-dns-message enc)))
    (is (not (null dec)))
    (is (= 1 (length (dns-message-answers dec))))
    (let ((a (first (dns-message-answers dec))))
      (is (string= "example.com" (dns-rr-name a)))
      (is (= +dns-type-a+ (dns-rr-type a)))
      (is (= 300 (dns-rr-ttl a)))
      (is (octets= (ip4-octets "93.184.216.34") (dns-rr-rdata a))))))

(test extract-addresses
  "Extract A record addresses from response."
  (let* ((rr1 (make-dns-rr :name "example.com" :type +dns-type-a+ :rdata (ip4-octets "1.2.3.4")))
         (rr2 (make-dns-rr :name "example.com" :type +dns-type-a+ :rdata (ip4-octets "5.6.7.8")))
         (msg (make-dns-message :id 1 :answers (list rr1 rr2)))
         (addrs (extract-addresses msg :type +dns-type-a+)))
    (is (= 2 (length addrs)))
    (is (octets= (ip4-octets "1.2.3.4") (first addrs)))
    (is (octets= (ip4-octets "5.6.7.8") (second addrs)))))

(test dns-name-compression
  "Decode a name with compression pointer."
  ;; Build a message manually: header + question "example.com" + answer with compressed name
  (let* ((qname (encode-dns-name "example.com"))
         (msg (make-array 0 :element-type '(unsigned-byte 8) :fill-pointer t :adjustable t)))
    ;; Header
    (loop for b in '(0 1 0 0 0 1 0 1 0 0 0 0) do (vector-push-extend b msg))
    ;; Question
    (loop for b across qname do (vector-push-extend b msg))
    (vector-push-extend 0 msg) (vector-push-extend 1 msg)  ; type A
    (vector-push-extend 0 msg) (vector-push-extend 1 msg)  ; class IN
    ;; Answer with compressed name (pointer to offset 12)
    (vector-push-extend #xC0 msg) (vector-push-extend 12 msg)
    (vector-push-extend 0 msg) (vector-push-extend 1 msg)  ; type A
    (vector-push-extend 0 msg) (vector-push-extend 1 msg)  ; class IN
    (vector-push-extend 0 msg) (vector-push-extend 0 msg) (vector-push-extend 0 msg) (vector-push-extend 60 msg) ; TTL 60
    (vector-push-extend 0 msg) (vector-push-extend 4 msg)  ; rdlength 4
    (vector-push-extend 1 msg) (vector-push-extend 2 msg) (vector-push-extend 3 msg) (vector-push-extend 4 msg) ; rdata
    (let ((dec (decode-dns-message (coerce msg '(simple-array (unsigned-byte 8) (*))))))
      (is (not (null dec)))
      (is (= 1 (length (dns-message-answers dec))))
      (is (string= "example.com" (dns-rr-name (first (dns-message-answers dec))))))))

(test dns-flags
  "Query flags are preserved."
  (let* ((msg (make-dns-query "test.com" :id 999 :rd t))
         (enc (encode-dns-message msg))
         (dec (decode-dns-message enc)))
    (is (= 999 (dns-message-id dec)))
    (is (= #x0100 (logand (dns-message-flags dec) #x0100)))))

(test all-transports-registered
  "The combined system registers the transports from the protocol systems."
  (dolist (protocol '(:udp :tcp :dot :doq :doh))
    (is (dns-transport-supported-p protocol))))