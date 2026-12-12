# Running ACRA

ACRA requires Python 3.11+ and the packages in [`requirements.txt`](requirements.txt). Commands below assume a terminal in the project root.

## Windows PowerShell

```powershell
python --version
python -m pip install -r requirements.txt
python run_acra.py --web
```

Open [http://127.0.0.1:8765](http://127.0.0.1:8765); stop with **Ctrl+C**.

```powershell
python run_acra.py examples/vulnerable_demo.py
python run_acra.py . --recursive --output acra-report.json
```

The package can also be started with `python -m acra --web` or the installed `acra --web` command.

## macOS and Linux

```bash
python3 --version
python3 -m pip install -r requirements.txt
python3 run_acra.py --web
python3 run_acra.py . --recursive --output acra-report.json
```

The first scan for each language downloads and caches its Tree-sitter grammar. Source code is not part of that grammar download.

## Optional OpenAI / FAISS review

Install the extra packages:

```powershell
python -m pip install -r requirements-ai.txt
$env:OPENAI_API_KEY = "your-key"
python run_acra.py --web
```

The web page enables AI only when its dependencies and key are detected. Check **Optional OpenAI second opinion** for a scan only if you consent to sending its source chunks to OpenAI. CLI users opt in with `--ai`.

On macOS/Linux, configure the key using `export OPENAI_API_KEY="your-key"`.

## Docker

Build the image and run the local browser app:

```powershell
docker build -t acra .
docker run --rm -p 127.0.0.1:8765:8765 acra
```

To enable AI inside the container, pass the host key at runtime:

```powershell
$env:OPENAI_API_KEY = "your-key"
docker run --rm -p 127.0.0.1:8765:8765 -e OPENAI_API_KEY acra
```

To scan a host folder from a container:

```powershell
docker run --rm -v "${PWD}:/workspace:ro" acra python run_acra.py /workspace --recursive
```

## Tests and exit codes

```powershell
python -m unittest discover -v
python run_acra.py --help
```

- `0`: completed without findings or scan errors.
- `1`: one or more findings.
- `2`: invalid input, file/report error, or explicitly requested AI failure.

The demo `examples/vulnerable_demo.py` intentionally produces findings and exits with `1`.
