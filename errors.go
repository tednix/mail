package mail

import (
	"fmt"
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

// A RefusedRecipient is one recipient that the server refused.
type RefusedRecipient struct {
	// Address is the address of the recipient.
	Address string
	// Err is the reply of the server to the RCPT command for this
	// recipient. It is a *textproto.Error.
	Err error
}

// A RefusedRecipientsError says that a mail was sent, but not to all of its
// recipients: the server refused the ones in Refused. Every other recipient
// of the mail got it.
//
// A send returns it only when Dialer.SkipRefusedRecipients is true.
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
