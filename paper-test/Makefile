# Build the Crypto-SWE-Bench test-split report.
#   make          regenerate tables from data/ and build main.pdf (TeX Live in Docker unless LOCAL_TEX=1)
#   make tables   only regenerate generated/*.tex
#   make clean    remove LaTeX build files

PYTHON   ?= ../.venv/bin/python
TEXIMAGE ?= texlive/texlive:latest-small
LATEXMK  := latexmk -pdf -interaction=nonstopmode -halt-on-error -file-line-error

ifeq ($(LOCAL_TEX),1)
TEX := $(LATEXMK)
else
TEX := docker run --rm -v "$(CURDIR)":/paper -w /paper $(TEXIMAGE) $(LATEXMK)
endif

.PHONY: all pdf tables clean

all: tables pdf

tables:
	cd .. && $(abspath $(PYTHON)) $(notdir $(CURDIR))/scripts/make_tables.py

pdf:
	$(TEX) main.tex

clean:
	rm -f main.aux main.bbl main.blg main.fdb_latexmk main.fls main.log main.out main.toc main.lof main.lot
