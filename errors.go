package mail

import (
	"fmt"
	"net/textproto"
	"strings"
)

// A SendError represents the failure to transmit a Message, detailing the cause
// of the failure and index of the Message within a batch.
type SendError struct {
	// Index specifies the index of the Message within a batch.
	Index uint
	Cause error
}

func (err *SendError) Error() string {
	return fmt.Sprintf("gomail: could not send email %d: %v",
		err.Index+1, err.Cause)
}

// Unwrap returns the cause of the failure, so that errors.Is and errors.As
// can look for it in a SendError.
func (err *SendError) Unwrap() error {
	return err.Cause
}

// A RefusedRecipient is one recipient that the server refused.
type RefusedRecipient struct {
	// Address is the address of the recipient.
	Address string
	// Err is the reply of the server to the RCPT command for this
	// recipient.
	Err *textproto.Error
}

// Temporary reports whether the server refused the recipient only for now,
// with a 4xx reply, for example because the mailbox is full. The server may
// accept the recipient later. A recipient refused with a 5xx reply is refused
// for good.
func (r RefusedRecipient) Temporary() bool {
	return r.Err.Code >= 400 && r.Err.Code <= 499
}

// A RefusedRecipientsError says that a mail was sent, but not to all of its
// recipients: the server refused the ones in Refused. Every other recipient
// of the mail got it.
//
// A send returns it only when Dialer.SkipRefusedRecipients is true. Send and
// Dialer.DialAndSend return it as the cause of a *SendError, like every
// other error of a send. Use errors.As to find it:
//
//	var refused *mail.RefusedRecipientsError
//	if errors.As(err, &refused) {
//		// The mail was sent. refused.Refused lists who did not get it.
//	}
//
// To send the mail again to some of the refused recipients, such as the ones
// refused only for now, give their addresses to Send with a SendFunc:
//
//	s, err := d.Dial()
//	if err != nil {
//		return err
//	}
//	defer s.Close()
//	return mail.Send(mail.SendFunc(func(from string, _ []string, msg io.WriterTo) error {
//		return s.Send(from, addresses, msg)
//	}), m)
//
// Three things to know when you send a mail again:
//
//   - Call Dial for every attempt. When the server refuses every recipient,
//     the mail stays open on that connection, and the server may answer the
//     next mail on it with an error.
//   - The mail is written again. The To header still names every recipient,
//     but the Date header is new, unless you set it yourself.
//   - A file added with AttachReader or EmbedReader is empty the second time,
//     because its reader is already at the end. Use SetCopyFunc with a
//     function that starts from the first byte.
//
// Send stops at the first error, and this is an error. In a batch of several
// messages, the messages after this one are not sent.
type RefusedRecipientsError struct {
	// Refused lists the refused recipients in the order they were sent to
	// the server. It is never empty.
	Refused []RefusedRecipient
}

func (err *RefusedRecipientsError) Error() string {
	refused := make([]string, 0, len(err.Refused))
	for _, r := range err.Refused {
		refused = append(refused, fmt.Sprintf("%s (%v)", r.Address, r.Err))
	}
	return "gomail: the mail was sent, but the server refused these recipients: " +
		strings.Join(refused, ", ")
}
