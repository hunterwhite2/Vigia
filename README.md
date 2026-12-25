# Vigia

A basic, simple malicious file scanner for Windows PCs, written in Python with PySide6.

The interface is in Portuguese.

## Features

- Quick scan and full scan
- Running process check
- File and folder exclusions
- Quarantine with restore
- Detection by SHA-256 hash and simple rules for suspicious files
- Built-in help tab

## Running it

Requires Python 3.11 or newer.

```
pip install -r requirements.txt
python vigia.py
```

## Building the .exe

```
pip install pyinstaller
python -m PyInstaller --onefile --noconsole --name Vigia --collect-data qtawesome vigia.py
```

The executable is created in the `dist` folder.

## Signatures

No hash database is included. Download a SHA-256 list (for example from MalwareBazaar by abuse.ch) and load it with **Importar assinaturas**. Each import replaces the previous one.

Without a list, only the EICAR test file and the suspicious behavior rules are detected.

## Limitations

This is not an antivirus. It has no real-time protection, does not look inside compressed files, does not read process memory and can raise false positives. Keep Windows Defender turned on.