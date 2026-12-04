"""Vercel entry point for the Streamlit application."""

from pathlib import Path

import streamlit as st

app = st.App(Path(__file__).resolve().parent / "app" / "app.py")
