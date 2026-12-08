def split_args(t):
    out=[];depth=0;cur=''
    for ch in t:
        if ch in '(<': depth+=1
        if ch in ')>': depth-=1
        if ch==',' and depth==0: out.append(cur.strip()); cur=''
        else: cur+=ch
    out.append(cur.strip()); return out

def find_st_span(block):
    i = block.find('St(')
    if i < 0: return None
    d=0
    for k in range(i+2, len(block)):
        if block[k] in '(<': d+=1
        if block[k] in ')>': d-=1
        if d==0: return block[i+3:k]
    return None
