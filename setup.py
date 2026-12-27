from setuptools import find_packages, setup

setup(
    name="anonymize_data",
    version="0.2.0",
    packages=find_packages(),
    extras_require={
        "anonymization": [
            "presidio-analyzer",
            "presidio-anonymizer",
        ],
        "synthetic": [
            "faker>=30.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "anonymize-data=anonymize_data.__main__:main",
        ],
    },
)
