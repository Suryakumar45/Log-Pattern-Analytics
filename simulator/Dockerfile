FROM python:3.12-slim
WORKDIR /sim
COPY simulator.py .
ENV DEMO_URL=http://demo-site
ENTRYPOINT ["python", "simulator.py"]
CMD ["all"]
