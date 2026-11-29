FROM python:3.12-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends php-cli php-mysql strace iputils-ping netcat-openbsd curl git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir "numpy==2.3.4" "scikit-learn==1.7.2"
WORKDIR /workspace/experiment-b/paper1-benign-adaptation
CMD ["python", "campaign.py"]
