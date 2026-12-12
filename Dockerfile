FROM python:3.12-slim
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir '.[ai]'

RUN useradd --create-home --uid 10001 app
COPY --chown=app:app run_acra.py ./run_acra.py
USER app

RUN python -c "from tree_sitter_language_pack import Pack; Pack.new().download(['python', 'javascript', 'typescript', 'java', 'csharp', 'go'])"

EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s --start-period=3s --retries=3 \
    CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8765/', timeout=2)" || exit 1

CMD ["python", "-m", "acra", "--web", "--host", "0.0.0.0"]

