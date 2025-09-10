#!/usr/bin/env python3
import os
import socket
import argparse
import getpass
import base64
from email.mime.multipart import MIMEMultipart
from email.mime.image import MIMEImage
from email.utils import formataddr
import glob
from datetime import datetime
import ssl

class SMTPClient:
    def __init__(self, server, port, verbose=False):
        self.server = server
        self.port = port
        self.verbose = verbose
        self.sock = None
        self.buffer_size = 4096
        self.timeout = 30

    def connect(self, use_ssl=False):
        try:
            self.sock = socket.create_connection(
                (self.server, self.port),
                timeout=self.timeout
            )
            if self.verbose:
                print(f"Connected to {self.server}:{self.port}")

            self.sock.settimeout(self.timeout)

            response = self._get_response()
            if not response.startswith('220'):
                raise Exception(f"Invalid server greeting: {response}")

            ehlo_response = self._send_command("EHLO client.example.com")

            if not use_ssl and self.port == 587:
                if "STARTTLS" in ehlo_response:
                    if self.verbose:
                        print("Starting TLS encryption")
                    self._start_ssl()
                    ehlo_response = self._send_command("EHLO client.example.com")
                else:
                    raise Exception("Server does not support STARTTLS")

            elif use_ssl and self.port == 465:
                if self.verbose:
                    print("Using direct SSL connection")
                self._wrap_with_ssl()

            return True

        except Exception as e:
            print(f"Connection error: {str(e)}")
            if self.sock:
                self.sock.close()
            return False

    def _start_ssl(self):
        """Устанавливает STARTTLS соединение"""
        response = self._send_command("STARTTLS")
        if not response.startswith('220'):
            raise Exception(f"STARTTLS failed: {response}")
        self._wrap_with_ssl()

    def _wrap_with_ssl(self):
        """Обертывает сокет в SSL"""
        context = ssl.create_default_context()
        try:
            self.sock = context.wrap_socket(
                self.sock,
                server_hostname=self.server
            )
        except ssl.SSLError as e:
            raise Exception(f"SSL handshake failed: {str(e)}")

    def authenticate(self, username, password):
        """Аутентификация на SMTP сервере"""
        try:
            auth_response = self._send_command("AUTH LOGIN")
            if not auth_response.startswith('334'):
                raise Exception(f"Unexpected AUTH response: {auth_response}")

            user_response = self._send_command(base64.b64encode(username.encode()).decode())
            if not user_response.startswith('334'):
                raise Exception(f"Username rejected: {user_response}")

            pass_response = self._send_command(base64.b64encode(password.encode()).decode())
            if not pass_response.startswith('235'):
                raise Exception(f"Authentication failed: {pass_response}")

            return True
        except Exception as e:
            print(f"Authentication failed: {str(e)}")
            return False

    def send_mail(self, sender, recipient, message):
        try:
            # Проверка соединения
            if not self.sock:
                raise Exception("Connection lost")

            # Устанавливаем отправителя/получателя
            self._send_command(f"MAIL FROM:<{sender}>")
            self._send_command(f"RCPT TO:<{recipient}>")

            self._send_command("DATA")

            message_str = message if isinstance(message, str) else message.decode()
            if "Date:" not in message_str:
                message_str = f"Date: {datetime.now().strftime('%a, %d %b %Y %H:%M:%S %z')}\n{message_str}"

            chunks = [message_str[i:i + 1024] for i in range(0, len(message_str), 1024)]
            for chunk in chunks:
                self.sock.sendall(chunk.encode())
                time.sleep(0.05)

            self.sock.sendall(b"\r\n.\r\n")
            response = self._get_response()

            return response.startswith('250')

        except Exception as e:
            print(f"Send error: {str(e)}")
            return False

    def quit(self):
        """Корректное завершение сессии"""
        try:
            if self.sock:
                self._send_command("QUIT")
        except Exception:
            pass
        finally:
            if self.sock:
                self.sock.close()
            self.sock = None

    def _send_command(self, command):
        """Отправка команды с обработкой таймаутов"""
        if self.verbose:
            print(f"C: {command}")

        if not self.sock:
            raise Exception("Not connected to server")

        try:
            # Убедимся, что timeout установлен
            self.sock.settimeout(self.timeout)
            self.sock.sendall(f"{command}\r\n".encode())
            return self._get_response()
        except socket.timeout:
            raise Exception(f"Timeout while sending command: {command}")
        except Exception as e:
            raise Exception(f"Send failed: {str(e)}")

    def _get_response(self):
        """Чтение ответа сервера"""
        response = b""
        while True:
            try:
                part = self.sock.recv(self.buffer_size)
                if not part:
                    break
                response += part
                # Проверяем завершение ответа по символу новой строки
                if response.endswith(b'\r\n'):
                    break
            except socket.timeout:
                break

        decoded = response.decode('utf-8', errors='replace').strip()
        if self.verbose:
            print(f"S: {decoded}")

        if not decoded:
            raise Exception("Empty server response")

        code = int(decoded[:3]) if decoded[:3].isdigit() else 0
        if code >= 400:
            raise Exception(f"SMTP error: {decoded}")

        return decoded


def get_images(directory):
    """Поиск изображений в указанной директории"""
    extensions = ['*.jpg', '*.jpeg', '*.png', '*.gif', '*.bmp']
    images = []
    for ext in extensions:
        images.extend(glob.glob(os.path.join(directory, ext)))
    return images


def create_message(sender, recipient, subject, images):
    """Создание MIME сообщения с вложениями"""
    msg = MIMEMultipart()
    msg['From'] = formataddr(('', sender)) if sender else '<>'
    msg['To'] = recipient
    msg['Subject'] = subject

    for image_path in images:
        try:
            with open(image_path, 'rb') as f:
                img_data = f.read()
            filename = os.path.basename(image_path)
            mime_img = MIMEImage(img_data, name=filename)
            msg.attach(mime_img)
        except Exception as e:
            print(f"Failed to attach {image_path}: {str(e)}")
            continue

    return msg.as_string()


def main():
    """Основная функция"""
    parser = argparse.ArgumentParser(description="Send images as email attachments")
    parser.add_argument('--ssl', action='store_true', help='Use SSL (default: False)')
    parser.add_argument('-s', '--server', required=True, help='SMTP server address[:port]')
    parser.add_argument('-t', '--to', required=True, help='Recipient email address')
    parser.add_argument('-f', '--from', dest='sender', default='<>', help='Sender email address (default: <>)')
    parser.add_argument('--subject', default='Happy Pictures', help='Email subject (default: Happy Pictures)')
    parser.add_argument('--auth', action='store_true', help='Enable SMTP authentication')
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose output')
    parser.add_argument('-d', '--directory', default='.', help='Directory with images (default: current)')

    args = parser.parse_args()

    # Разбор адреса сервера и порта
    server_parts = args.server.split(':')
    server = server_parts[0]
    try:
        port = int(server_parts[1]) if len(server_parts) > 1 else (465 if args.ssl else 587)
    except ValueError:
        print("Invalid port number")
        return

    # Поиск изображений
    images = get_images(args.directory)
    if not images:
        print(f"No images found in directory: {args.directory}")
        return

    if args.verbose:
        print(f"Found {len(images)} images to send")

    # Создание сообщения
    msg = create_message(args.sender, args.to, args.subject, images)

    if args.verbose:
        print(f"Message size: {len(msg)} bytes")

    # Инициализация SMTP клиента
    client = SMTPClient(server, port, args.verbose)

    # Установка соединения
    if not client.connect(args.ssl):
        return

    # Аутентификация
    if args.auth:
        username = input("Enter SMTP username: ").strip()
        password = getpass.getpass("Enter SMTP password: ").strip()
        if not client.authenticate(username, password):
            client.quit()
            return

    # Отправка письма
    if client.send_mail(args.sender, args.to, msg):
        print(f"Successfully sent {len(images)} images to {args.to}")
    else:
        print("Failed to send email")

    # Завершение сессии
    client.quit()

if __name__ == '__main__':
    main()