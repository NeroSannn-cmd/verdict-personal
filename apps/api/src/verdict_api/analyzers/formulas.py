"""Whether a spreadsheet formula only calculates.

A formula is read left to right, so that a quoted string, a quoted sheet name or
a bracketed column name cannot hide or invent what follows it. Every call must
name a function on the list: a function nobody thought of, a defined name called
as one, and a call of a computed value are all refused.
"""

from __future__ import annotations

import re

# Worksheet functions that only compute from the workbook. Not here: anything that
# fetches (WEBSERVICE, IMAGE, RTD, STOCKHISTORY, CUBE*, IMPORT*, TRANSLATE),
# runs code (CALL, REGISTER, EXEC, PY), or takes a function as an argument
# (LAMBDA, MAP, REDUCE, GROUPBY and their like).
_FUNCTIONS = frozenset("""
ABS ACCRINT ACCRINTM ACOS ACOSH ACOT ACOTH ADDRESS AGGREGATE AMORDEGRC AMORLINC
AND ANCHORARRAY ARABIC AREAS ARRAYTOTEXT ASC ASIN ASINH ATAN ATAN2 ATANH AVEDEV
AVERAGE AVERAGEA AVERAGEIF AVERAGEIFS BAHTTEXT BASE BESSELI BESSELJ BESSELK
BESSELY BETA.DIST BETA.INV BETADIST BETAINV BIN2DEC BIN2HEX BIN2OCT BINOM.DIST
BINOM.DIST.RANGE BINOM.INV BINOMDIST BITAND BITLSHIFT BITOR BITRSHIFT BITXOR
CEILING CEILING.MATH CEILING.PRECISE CELL CHAR CHIDIST CHIINV CHISQ.DIST
CHISQ.DIST.RT CHISQ.INV CHISQ.INV.RT CHISQ.TEST CHITEST CHOOSE CHOOSECOLS
CHOOSEROWS CLEAN CODE COLUMN COLUMNS COMBIN COMBINA COMPLEX CONCAT CONCATENATE
CONFIDENCE CONFIDENCE.NORM CONFIDENCE.T CONVERT CORREL COS COSH COT COTH COUNT
COUNTA COUNTBLANK COUNTIF COUNTIFS COUPDAYBS COUPDAYS COUPDAYSNC COUPNCD COUPNUM
COUPPCD COVAR COVARIANCE.P COVARIANCE.S CRITBINOM CSC CSCH CUMIPMT CUMPRINC DATE
DATEDIF DATEVALUE DAVERAGE DAY DAYS DAYS360 DB DBCS DCOUNT DCOUNTA DDB DEC2BIN
DEC2HEX DEC2OCT DECIMAL DEGREES DELTA DEVSQ DGET DISC DMAX DMIN DOLLAR DOLLARDE
DOLLARFR DPRODUCT DROP DSTDEV DSTDEVP DSUM DURATION DVAR DVARP ECMA.CEILING
EDATE EFFECT ENCODEURL EOMONTH ERF ERF.PRECISE ERFC ERFC.PRECISE ERROR.TYPE
EUROCONVERT EVEN EXACT EXP EXPAND EXPON.DIST EXPONDIST F.DIST F.DIST.RT F.INV
F.INV.RT F.TEST FACT FACTDOUBLE FALSE FDIST FILTER FILTERXML FIND FINDB FINV
FISHER FISHERINV FIXED FLOOR FLOOR.MATH FLOOR.PRECISE FORECAST FORECAST.ETS
FORECAST.ETS.CONFINT FORECAST.ETS.SEASONALITY FORECAST.ETS.STAT FORECAST.LINEAR
FORMULATEXT FREQUENCY FTEST FV FVSCHEDULE GAMMA GAMMA.DIST GAMMA.INV GAMMADIST
GAMMAINV GAMMALN GAMMALN.PRECISE GAUSS GCD GEOMEAN GESTEP GETPIVOTDATA GROWTH
HARMEAN HEX2BIN HEX2DEC HEX2OCT HLOOKUP HOUR HSTACK HYPERLINK HYPGEOM.DIST
HYPGEOMDIST IF IFERROR IFNA IFS IMABS IMAGINARY IMARGUMENT IMCONJUGATE IMCOS
IMCOSH IMCOT IMCSC IMCSCH IMDIV IMEXP IMLN IMLOG10 IMLOG2 IMPOWER IMPRODUCT
IMREAL IMSEC IMSECH IMSIN IMSINH IMSQRT IMSUB IMSUM IMTAN INDEX INDIRECT INFO INT
INTERCEPT INTRATE IPMT IRR ISBLANK ISERR ISERROR ISEVEN ISFORMULA ISLOGICAL ISNA
ISNONTEXT ISNUMBER ISO.CEILING ISODD ISOMITTED ISOWEEKNUM ISPMT ISREF ISTEXT JIS
KURT LARGE LCM LEFT LEFTB LEN LENB LET LINEST LN LOG LOG10 LOGEST LOGINV
LOGNORM.DIST LOGNORM.INV LOGNORMDIST LOOKUP LOWER MATCH MAX MAXA MAXIFS MDETERM
MDURATION MEDIAN MID MIDB MIN MINA MINIFS MINUTE MINVERSE MIRR MMULT MOD MODE
MODE.MULT MODE.SNGL MONTH MROUND MULTINOMIAL MUNIT N NA NEGBINOM.DIST
NEGBINOMDIST NETWORKDAYS NETWORKDAYS.INTL NOMINAL NORM.DIST NORM.INV NORM.S.DIST
NORM.S.INV NORMDIST NORMINV NORMSDIST NORMSINV NOT NOW NPER NPV NUMBERVALUE
OCT2BIN OCT2DEC OCT2HEX ODD ODDFPRICE ODDFYIELD ODDLPRICE ODDLYIELD OFFSET OR
PDURATION PEARSON PERCENTILE PERCENTILE.EXC PERCENTILE.INC PERCENTRANK
PERCENTRANK.EXC PERCENTRANK.INC PERMUT PERMUTATIONA PHI PHONETIC PI PMT
POISSON POISSON.DIST POWER PPMT PRICE PRICEDISC PRICEMAT PROB PRODUCT PROPER PV
QUARTILE QUARTILE.EXC QUARTILE.INC QUOTIENT RADIANS RAND RANDARRAY RANDBETWEEN
RANK RANK.AVG RANK.EQ RATE RECEIVED REGEXEXTRACT REGEXREPLACE REGEXTEST REPLACE
REPLACEB REPT RIGHT RIGHTB ROMAN ROUND ROUNDDOWN ROUNDUP ROW ROWS RRI RSQ SEARCH
SEARCHB SEC SECH SECOND SEQUENCE SERIES SERIESSUM SHEET SHEETS SIGN SIN SINGLE
SINH SKEW SKEW.P SLN SLOPE SMALL SORT SORTBY SQRT SQRTPI STANDARDIZE STDEV
STDEV.P STDEV.S STDEVA STDEVP STDEVPA STEYX SUBSTITUTE SUBTOTAL SUM SUMIF SUMIFS
SUMPRODUCT SUMSQ SUMX2MY2 SUMX2PY2 SUMXMY2 SWITCH SYD T T.DIST T.DIST.2T
T.DIST.RT T.INV T.INV.2T T.TEST TAKE TAN TANH TBILLEQ TBILLPRICE TBILLYIELD TDIST
TEXT TEXTAFTER TEXTBEFORE TEXTJOIN TEXTSPLIT TIME TIMEVALUE TINV TOCOL TODAY
TOROW TRANSPOSE TREND TRIM TRIMMEAN TRUE TRUNC TTEST TYPE UNICHAR UNICODE UNIQUE
UPPER VALUE VALUETOTEXT VAR VAR.P VAR.S VARA VARP VARPA VDB VLOOKUP VSTACK
WEEKDAY WEEKNUM WEIBULL WEIBULL.DIST WORKDAY WORKDAY.INTL WRAPCOLS WRAPROWS XIRR
XLOOKUP XMATCH XNPV XOR YEAR YEARFRAC YIELD YIELDDISC YIELDMAT Z.TEST ZTEST
""".split())  # noqa: SIM905 - a block of names reads better than 450 quoted ones
# What a file writes in front of a function that is newer than the format.
_PREFIXES = ("_XLFN.", "_XLWS.")
# A function handed over by name, to be called somewhere else.
_PASSED_FUNCTION = "_XLETA."

_PROGRAM = "a formula that can start another program"
_OUTWARD = "a formula that calls something not on the list of calculations"
_UNREADABLE = "a formula that cannot be read"

# Characters that end a word. Anything else, odd characters included, is part of
# the name. They are single tokens, apart from a whole string or quoted name. The
# repeats are possessive: giving characters back cannot end a string anywhere else.
_DELIMITERS = "+-*/^&=<>,;:(){}!%@"
_TOKEN_RE = re.compile(
    r"""(?P<space>\s++)|"(?:[^"]|"")*+"|'(?:[^']|'')*+'"""
    r"""|(?P<word>[^\s"'\[\]|""" + re.escape(_DELIMITERS) + r"""]++)|(?s:.)"""
)


def _closing_bracket(text: str, start: int) -> int:
    """Where the bracket opened at ``start`` closes, or -1. Inside one, "'"
    makes the next character plain."""
    depth, at = 0, start
    while at < len(text):
        if text[at] == "'":
            at += 1
        elif text[at] == "[":
            depth += 1
        elif text[at] == "]":
            depth -= 1
            if not depth:
                return at
        at += 1
    return -1


def problem(formula: str) -> str | None:
    """Why ``formula`` may do more than calculate, or None."""
    at = 0
    before = last = ""  # the two latest tokens, spaces left out
    while at < len(formula):
        match = _TOKEN_RE.match(formula, at)
        token, end = match[0], match.end()
        if match["space"]:
            at = end
            continue
        if token == "[":
            end = _closing_bracket(formula, at) + 1
            if not end:
                return _UNREADABLE
        elif token in ('"', "'", "]"):  # never closed, or never opened
            return _UNREADABLE
        # A pipe in a string or a column name is only text. In a quoted name it
        # can be the program of a DDE link.
        elif token == "|" or (token.startswith("'") and "|" in token):
            return _PROGRAM
        elif match["word"]:
            if token.upper().startswith(_PASSED_FUNCTION):
                return _OUTWARD
        elif token == "(" and last:
            # What is called is whatever stands before the parenthesis.
            if last[0] in ")}\"'[":
                return _OUTWARD
            if last not in _DELIMITERS and not _listed(last, before):
                return _OUTWARD
        before, last = last, token[0] if token[0] in "\"'[" else token
        at = end
    return None


def _listed(name: str, before: str) -> bool:
    """Whether a call of ``name`` is a call of a listed function. One written
    after a sheet, workbook or quoted name is somebody's own."""
    if before in ("!", "[", "'", '"'):
        return False
    name = name.upper()
    for prefix in _PREFIXES:
        name = name.removeprefix(prefix)
    return name in _FUNCTIONS
