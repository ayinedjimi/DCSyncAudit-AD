"""Setup configuration for DCSyncAudit-AD."""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="dcsyncaudit-ad",
    version="1.0.0",
    author="Ayi NEDJIMI",
    author_email="contact@ayinedjimi-consultants.fr",
    description="Active Directory DCSync Rights Auditor - Defensive security audit tool",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/ayinedjimi/DCSyncAudit-AD",
    project_urls={
        "Bug Tracker": "https://github.com/ayinedjimi/DCSyncAudit-AD/issues",
        "Documentation": "https://github.com/ayinedjimi/DCSyncAudit-AD#readme",
    },
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "Topic :: System :: Systems Administration :: Authentication/Directory :: LDAP",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
    install_requires=[
        "ldap3>=2.9",
        "rich>=13.0",
        "pandas>=1.5",
        "openai>=1.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0",
            "pytest-cov>=4.0",
            "flake8>=6.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "dcsyncaudit-ad=dcsyncaudit_ad.cli:main",
        ],
    },
)
