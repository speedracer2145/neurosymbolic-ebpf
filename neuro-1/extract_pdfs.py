#!/usr/bin/env python3
import sys, os

BASE = "/Users/alok/Desktop/iit hyd/neurosymbolic programming"
OUT = "/Users/alok/.gemini/antigravity/brain/75b9a474-c0c7-41c0-a830-1b2f31debc34/scratch"
os.makedirs(OUT, exist_ok=True)

pdfs = {
    "yaksha_prashna": os.path.join(BASE, "Yaksha Prashna.pdf"),
    "bin2summary": os.path.join(BASE, "bin2summary.pdf"),
    "clap": os.path.join(BASE, "CLAP .pdf"),
}

# Try different PDF libraries
def try_pypdf(path):
    import pypdf
    reader = pypdf.PdfReader(path)
    pages = []
    for i, page in enumerate(reader.pages):
        text = page.extract_text()
        if text:
            pages.append(f"--- PAGE {i+1} ---\n{text}")
    return "\n\n".join(pages)

def try_pypdf2(path):
    import PyPDF2
    reader = PyPDF2.PdfReader(path)
    pages = []
    for i, page in enumerate(reader.pages):
        text = page.extract_text()
        if text:
            pages.append(f"--- PAGE {i+1} ---\n{text}")
    return "\n\n".join(pages)

def try_pdfminer(path):
    from pdfminer.high_level import extract_text
    return extract_text(path)

def try_pdfplumber(path):
    import pdfplumber
    pages = []
    with pdfplumber.open(path) as pdf:
        for i, page in enumerate(pdf.pages):
            text = page.extract_text()
            if text:
                pages.append(f"--- PAGE {i+1} ---\n{text}")
    return "\n\n".join(pages)

extractors = [
    ("pypdf", try_pypdf),
    ("PyPDF2", try_pypdf2),
    ("pdfminer", try_pdfminer),
    ("pdfplumber", try_pdfplumber),
]

for name, path in pdfs.items():
    print(f"\n{'='*50}")
    print(f"Processing: {name}")
    print(f"File: {path}")
    
    text = None
    for lib_name, extractor in extractors:
        try:
            text = extractor(path)
            print(f"  Extracted with {lib_name}: {len(text)} chars")
            break
        except ImportError:
            print(f"  {lib_name}: not available")
        except Exception as e:
            print(f"  {lib_name}: failed - {e}")
    
    if text:
        out_path = os.path.join(OUT, f"{name}.txt")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"  Saved to: {out_path}")
        print(f"  Preview (first 500 chars):\n{text[:500]}")
    else:
        print(f"  FAILED to extract text from {name}")

print("\nDone!")
