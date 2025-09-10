import imaplib
import email
from email.header import decode_header
import getpass
import argparse
from datetime import datetime
import ssl
from typing import List, Dict, Tuple, Optional

def decode_email_header(header: str) -> str:
    decoded_parts = decode_header(header)
    result = []
    for part, encoding in decoded_parts:
        if isinstance(part, bytes):
            if encoding:
                try:
                    result.append(part.decode(encoding))
                except:
                    result.append(part.decode('utf-8', errors='replace'))
            else:
                result.append(part.decode('utf-8', errors='replace'))
        else:
            result.append(part)
    return ' '.join(result)


def get_email_info(imap: imaplib.IMAP4, mail_id: str) -> Dict:
    _, data = imap.fetch(mail_id, '(RFC822)')
    raw_email = data[0][1]
    msg = email.message_from_bytes(raw_email)

    subject = decode_email_header(msg.get('Subject', '(no subject)'))
    from_ = decode_email_header(msg.get('From', 'Unknown'))
    to = decode_email_header(msg.get('To', 'Unknown'))
    date = msg.get('Date', 'Unknown')
    size = len(raw_email)

    attachments = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_disposition() == 'attachment':
                filename = part.get_filename()
                if filename:
                    filename = decode_email_header(filename)
                    attachments.append({
                        'filename': filename,
                        'size': len(part.get_payload(decode=True))
                    })

    return {
        'subject': subject,
        'from': from_,
        'to': to,
        'date': date,
        'size': size,
        'attachments': attachments,
        'attachment_count': len(attachments)
    }


def print_email_table(emails: List[Dict]) -> None:
    print("\n{:<5} {:<30} {:<30} {:<40} {:<25} {:<10}".format(
        "ID", "From", "To", "Subject", "Date", "Size (bytes)"))
    print("-" * 150)

    for idx, email_info in enumerate(emails, 1):
        print("{:<5} {:<30} {:<30} {:<40} {:<25} {:<10}".format(
            idx,
            email_info['from'][:28] + '...' if len(email_info['from']) > 30 else email_info['from'],
            email_info['to'][:28] + '...' if len(email_info['to']) > 30 else email_info['to'],
            email_info['subject'][:38] + '...' if len(email_info['subject']) > 40 else email_info['subject'],
            email_info['date'][:24],
            email_info['size']
        ))


def print_attachments(email_info: Dict) -> None:
    if email_info['attachment_count'] > 0:
        print(f"\nAttachments ({email_info['attachment_count']}):")
        for attach in email_info['attachments']:
            print(f"  - {attach['filename']} ({attach['size']} bytes)")
    else:
        print("\nNo attachments")


def connect_to_server(server: str, port: int, use_ssl: bool) -> imaplib.IMAP4:
    if use_ssl:
        context = ssl.create_default_context()
        imap = imaplib.IMAP4_SSL(server, port, ssl_context=context)
    else:
        imap = imaplib.IMAP4(server, port)
    return imap


def main():
    parser = argparse.ArgumentParser(description='IMAP mailbox reader')
    parser.add_argument('--ssl', action='store_true', help='Use SSL connection')
    parser.add_argument('-s', '--server', required=True,
                        help='IMAP server address in format address[:port]')
    parser.add_argument('-n', nargs='*', type=int,
                        help='Range of emails to display (e.g., 1 10)')
    parser.add_argument('-u', '--user', required=True,
                        help='Username for authentication')
    args = parser.parse_args()

    server_parts = args.server.split(':')
    server = server_parts[0]
    port = int(server_parts[1]) if len(server_parts) > 1 else (993 if args.ssl else 143)

    password = getpass.getpass(f"Enter password for {args.user}: ")

    try:
        imap = connect_to_server(server, port, args.ssl)

        imap.login(args.user, password)
        imap.select('INBOX')

        _, message_ids = imap.search(None, 'ALL')
        message_ids = message_ids[0].split()

        if args.n:
            if len(args.n) == 1:
                message_ids = message_ids[:args.n[0]]
            elif len(args.n) >= 2:
                message_ids = message_ids[args.n[0] - 1:args.n[1]]

        if not message_ids:
            print("No emails found in the specified range.")
            return

        emails = []
        for mail_id in message_ids:
            email_info = get_email_info(imap, mail_id)
            emails.append(email_info)

        print_email_table(emails)

        for idx, email_info in enumerate(emails, 1):
            print(f"\nEmail {idx} details:")
            print(f"From: {email_info['from']}")
            print(f"To: {email_info['to']}")
            print(f"Subject: {email_info['subject']}")
            print(f"Date: {email_info['date']}")
            print(f"Size: {email_info['size']} bytes")
            print_attachments(email_info)

        imap.close()
        imap.logout()

    except imaplib.IMAP4.error as e:
        print(f"IMAP error: {e}")
    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    main()