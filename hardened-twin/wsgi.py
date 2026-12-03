"""WSGI entry point for the hardened IIoT Smart Controller twin."""

from iot_device import create_app

app = create_app()
