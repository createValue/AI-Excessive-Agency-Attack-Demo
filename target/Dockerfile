FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY app/ /app/

# uid 与 Ubuntu 24.04 默认用户一致（1000），宿主机挂载目录才不会权限打架
RUN useradd -m -u 1000 lab
USER lab

CMD ["python", "-c", "print('lab image ready')"]
