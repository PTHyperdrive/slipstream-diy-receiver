/* CRC16/CRC8 polynomial search using within-group packet differences.
   stdin: "<bits> <group>" per line. For E (crc start) and S (msg start), find polys with
   crc0(a^b over [S,E)) == field(a,E)^field(b,E) for every pair in the same group. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#define MAXP 256
#define MAXB 256
static uint8_t pk[MAXP][MAXB]; static char grp[MAXP][32]; static int np=0, nb=1<<30;
static uint32_t crc0(const uint8_t*b,int s,int e,uint32_t poly,int w){uint32_t c=0,top=1u<<(w-1),m=(1u<<w)-1;
 for(int i=s;i<e;i++){c^=(uint32_t)b[i]<<(w-1);c=(c&top)?((c<<1)^poly):(c<<1);c&=m;}return c;}
static uint32_t fld(const uint8_t*b,int p,int w,int r){uint32_t v=0;for(int k=0;k<w;k++)v=(v<<1)|b[p+(r?w-1-k:k)];return v;}
int main(void){char line[4096];
 while(fgets(line,sizeof line,stdin)&&np<MAXP){int n=0;char*p=line;while(*p=='0'||*p=='1')pk[np][n++]=*p++-'0';
  sscanf(p,"%31s",grp[np]); if(n<nb)nb=n; np++;}
 int pa[4096],pb[4096],npair=0;
 for(int i=0;i<np;i++)for(int j=0;j<i;j++)if(!strcmp(grp[i],grp[j])){pa[npair]=j;pb[npair]=i;npair++;break;}
 fprintf(stderr,"%d packets, %d pairs, %d bits\n",np,npair,nb);
 int hits=0;
 for(int w=16;w>=8;w-=8)for(int e=33;e+w<=nb;e++)for(int s=0;s<=e-8;s+=1)for(int r=0;r<2;r++)
  for(uint32_t poly=1;poly<(1u<<w);poly+=2){int ok=1;
   for(int q=0;q<npair&&ok;q++){uint8_t d[MAXB];for(int k=s;k<e;k++)d[k]=pk[pa[q]][k]^pk[pb[q]][k];
    if(crc0(d,s,e,poly,w)!=(fld(pk[pa[q]],e,w,r)^fld(pk[pb[q]],e,w,r)))ok=0;}
   if(ok){ if(s==0||s%8==0) printf("CRC%d poly=0x%0*X crc_at=%d msg_from=%d %s\n",w,w/4,poly,e,s,r?"reflected":"msb-first"); hits++; }
  }
 fprintf(stderr,"%d raw hits (all S)\n",hits);
 return 0;}
