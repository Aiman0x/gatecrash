FROM python:3.11-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -e ".[frameworks,ui]"
ENV PORT=7860
EXPOSE 7860
CMD ["python", "app.py"]