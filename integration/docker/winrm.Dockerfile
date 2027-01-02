# Mock WS-Management (WinRM) endpoint for the integration tests.
# WinRM has no Linux server implementation, so this container runs a small
# HTTPS mock (NTLM negotiate + WS-Man shell lifecycle) from winrm_mock.py.
FROM python:3.12-slim
WORKDIR /opt
COPY winrm_mock.py winrm-mock.crt winrm-mock.key /opt/
EXPOSE 5986
CMD ["python3", "/opt/winrm_mock.py", "5986", "/opt/winrm-mock.crt", "/opt/winrm-mock.key"]
