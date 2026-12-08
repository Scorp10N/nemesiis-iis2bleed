#!/usr/bin/env python3
"""Generate signatures/iis-fortigate.sig. Edit this file, not the output."""
from pathlib import Path
P=r'%(25){0,3}'                      # percent sign, tolerating nested encoding
def enc(*h): return '|'.join(P+x for x in h)
SEP=r'(\x2F|\x5C|'+enc('2f','5c','u002f','u005c')+')'
DOT=r'([.]|'+enc('2e','u002e')+')'
SP=r'( |'+enc('20','u0020')+')'
DOTDIR=SEP+'('+DOT+'{2}'+SP+'+|'+DOT+'{3,}'+SP+'*)'+SEP
FWQ=r'(\xEF\xBC\x82|'+P+'ef'+P+'bc'+P+'82|'+enc('uff02')+')'
CQ=r'(\xE2\x80[\x9C\x9D]|'+P+'e2'+P+'80'+P+'9[cd]|'+enc('u201[cd]')+'|'+FWQ+')'
U20=r'(\xE2\x80|'+P+'e2'+P+'80|'+enc('u20[0-9a-f]{2}')+')'
WS=r'([ \t]|'+enc('20','09')+')+'
VB=r'(shared'+WS+r'sub\b'+WS+r'new\b|(#|'+enc('23')+')end'+WS+r'externalsource\b|shared'+WS+r'sub\b[\s\S]{0,256}?end'+WS+r'sub\b)'
CL=r'(\x2F|'+enc('2f')+')([(]|'+enc('28')+')[a-z]([(]|'+enc('28')+r')[^?\x2F]{0,128}?([)]|'+enc('29')+r'){2}[^?]{0,512}?'+DOT+'{2}'+SEP
CLQ=DOT+r'{2}([?]|'+enc('3f')+')'+SEP+DOT+'{2}'
# VB #ExternalSource("file",N) breakout: quote , number ) newline
Q=r'(\x22|\x93|\x94|\xE2\x80[\x9C-\x9F]|\xEF\xBC\x82|'+enc('22','93','94','u0022','u201[c-f]','uff02')+'|'+P+'e2'+P+'80'+P+'9[c-f]|'+P+'ef'+P+'bc'+P+'82)'
W=r'([ \t\r\n\x0B\x0C+]|\xC2\xA0|'+enc('20','09','0a','0d','0b','0c','2b','u0020')+'|'+P+'c2'+P+'a0)*'
COMMA=r'(,|\xEF\xBC\x8C|'+enc('2c','u002c','uff0c')+'|'+P+'ef'+P+'bc'+P+'8c)'
NUM=r'([0-9]|\xEF\xBC[\x90-\x99]|'+enc('3[0-9]','u003[0-9]','uff1[0-9]')+'|'+P+'ef'+P+'bc'+P+'9[0-9])+'
SUF=r'(u|'+enc('55','75','u0055','u0075')+')?([sil%&]|'+enc('25','26','53','73','49','69','4c','6c','u00(25|26|53|73|49|69|4c|6c)')+')?'
RP=r'([)]|\xEF\xBC\x89|'+enc('29','u0029','uff09')+'|'+P+'ef'+P+'bc'+P+'89)'
NL=r'(\x00|\r|\n|\x85|\xC2\x85|\xE2\x80[\xA8\xA9]|'+enc('00','0d','0a','85','u000[0ad]','u0085','u202[89]')+'|'+P+'c2'+P+'85|'+P+'e2'+P+'80'+P+'a[89])'
BREAK=Q+W+COMMA+W+NUM+SUF+W+RP+W+NL
def sig(name,i,sev,*pc,ctx='uri'):
    body=''.join(f' --pcre "/{p}/{f}"; --context {ctx};' for p,f in pc)
    return f'F-SBID( --name "{name}"; --attack_id {i}; --protocol tcp; --service HTTP; --flow from_client; --severity {sev};{body} )'
lines=[
 sig('IIS.NemesIIS.DotDir.Quote',9101,'critical',(r'^[^?]*'+DOTDIR,'i'),(r'^[^?]*'+CQ,'i')),
 sig('IIS.NemesIIS.DotDir.U20xx',9102,'high',(SEP+DOT+'{3}','i'),(U20,'i')),
 sig('IIS.NemesIIS.VBCode.URI',9103,'critical',(VB,'i')),
 sig('IIS.NemesIIS.Cookieless.Traversal',9104,'high',(CL,'i')),
 sig('IIS.NemesIIS.Cookieless.QueryPath',9105,'high',(r'(\x2F|'+enc('2f')+')([(]|'+enc('28')+')','i'),(CLQ,'i')),
 sig('IIS.NemesIIS.FullwidthQuote.DotDot',9106,'high',(FWQ,'i'),(SEP+DOT+'{2}','i')),
 sig('IIS.NemesIIS.ExtSource.Breakout',9107,'critical',(BREAK,'i')),
]
# iis2bleed (CVE-2026-145705)
lines += [
 r'F-SBID( --name "IIS.Bleed.MultiRange"; --attack_id 9111; --protocol tcp; --service HTTP; --flow from_client; --severity high; --pcre "/^range[ \t]*:[ \t]*bytes[ \t]*=[^\r\n]*,/im"; --context header; )',
 r'F-SBID( --name "IIS.Bleed.ShortName.Config"; --attack_id 9112; --protocol tcp; --service HTTP; --flow from_client; --severity high; --pcre "/(~|%(25){0,3}7e|%u007e)[0-9]{1,6}([.]|%(25){0,3}2e|%u002e)con(?![a-z0-9])/i"; --context uri; )',
]
Path(__file__).with_name('signatures').joinpath('iis-fortigate.sig').write_text('\n'.join(lines) + '\n')
