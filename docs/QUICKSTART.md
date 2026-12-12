# ACRA quick start

ACRA scans **Python, JavaScript, TypeScript, Java, C#, and Go** with local static rules. An OpenAI + FAISS second opinion is optional and must be enabled per scan.

## Run locally

Requires Python 3.11+:

```powershell
python -m pip install -r requirements.txt
python run_acra.py --web
```

Open [http://127.0.0.1:8765](http://127.0.0.1:8765). Choose supported source files/folders or paste code. Stop the local server with **Ctrl+C**.

## Terminal scans

```powershell
python run_acra.py examples/vulnerable_demo.py
python run_acra.py src --recursive
python run_acra.py . --recursive --output review.json
```

The deliberately unsafe [`vulnerable_demo.py`](../examples/vulnerable_demo.py) is only a demo fixture. A scan that finds issues exits with code `1`; invalid input or scan errors exit with `2`.

## Optional OpenAI + FAISS review

Install the extra packages and set your key in the shell (do not commit it):

```powershell
python -m pip install -r requirements-ai.txt
$env:OPENAI_API_KEY = "your-key"
python run_acra.py --web
```

Enable the OpenAI checkbox only for scans whose source you are allowed to send to OpenAI. Or explicitly opt in from the CLI:

```powershell
python run_acra.py src --recursive --ai --output ai-review.json
```

`python -m acra` and the installed `acra` command are also available after installation.

For architecture, supported checks, privacy, Docker, and limitations, see [README.md](../README.md). For platform-specific commands, see [RUN.md](RUN.md).
