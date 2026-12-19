// SPDX-License-Identifier: BSD-2-Clause-Patent
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/sha.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cassert>
#include <functional>
#include <fstream>
#include "../RootDiagnostics.h"
using IOReturn=uint32_t;
constexpr IOReturn kIOReturnSuccess=0;
constexpr unsigned kDataMax=131072;
static UfsRootDiagnostics gRootDiagnostic;
static uint8_t header[4096],entries[16384],manifest[4096],altManifest[4096];
static uint64_t userdata=8,altPart=0;
static unsigned reads;
static bool failRead;
static IOReturn hostRead4k(uint8_t,uint64_t lba,uint32_t blocks,void *out) {
  ++reads; if(failRead) return 1;
  if(lba==1 && blocks==1) memcpy(out,header,4096);
  else if(lba==2 && blocks<=4) memcpy(out,entries,blocks*4096);
  else if(lba==userdata && blocks==1) memcpy(out,manifest,4096);
  else if(altPart && lba==altPart && blocks==1) memcpy(out,altManifest,4096);
  else { assert(false); }
  return 0;
}
#include "../RootLayout.h"
static void put32(uint8_t *p,uint32_t v) { for(unsigned i=0;i<4;++i)p[i]=uint8_t(v>>(i*8)); }
static void put64(uint8_t *p,uint64_t v) { for(unsigned i=0;i<8;++i)p[i]=uint8_t(v>>(i*8)); }
static void checksums() {
  SHA256(manifest,4064,manifest+4064);
  put32(header+88,rootCrc32(entries,32*128));
  put32(header+16,rootCrc32(header,92,true));
}
static void fixture() {
  memset(header,0,sizeof(header)); memset(entries,0,sizeof(entries)); memset(manifest,0,sizeof(manifest));
  memset(altManifest,0,sizeof(altManifest));
  reads=0; failRead=false; userdata=8; altPart=0;
  memcpy(header,"EFI PART",8); put32(header+8,0x10000);put32(header+12,92);
  put64(header+24,1);put64(header+32,511);put64(header+40,6);put64(header+48,506);
  put64(header+72,2);put32(header+80,32);put32(header+84,128);
  entries[0]=1; entries[16]=2;put64(entries+32,8);put64(entries+40,506);
  for(unsigned i=0;i<8;++i)entries[56+2*i]="userdata"[i];
  memcpy(manifest,"SHNGROOT",8);put32(manifest+8,1);put32(manifest+12,2);put64(manifest+16,65536);
  for(unsigned i=0;i<2;++i) {
    uint8_t *e=manifest+24+i*128;strcpy(reinterpret_cast<char *>(e),i?"SystemOS":"OS");
    put64(e+32,4096+i*16384);put64(e+40,8192+512);put32(e+48,512);put32(e+52,1);
  }
  checksums();
}
static void expect(const std::function<void()> &change,bool gpt,uint32_t status,bool rehash=true) {
  fixture();change();if(rehash)checksums();RootLayout layout;const char *why=nullptr;
  bool result=findRootLayout(&layout,&why);
  assert(result==gpt);if(gpt)assert(layout.manifestStatus==status);
  if(!result || status)assert(layout.windows==0);
}
int main(int argc,char **argv) {
  assert(rootCrc32(reinterpret_cast<const uint8_t *>("123456789"),9)==0xcbf43926);
  expect([]{},true,0);
  expect([]{header[16]^=1;},false,0,false);
  expect([]{entries[16]^=1;},false,0,false);
  expect([]{put32(header+12,4097);},false,0);
  expect([]{put64(header+24,2);},false,0);
  expect([]{put32(header+20,1);},false,0);
  expect([]{put32(header+80,129);},false,0);
  expect([]{put64(header+32,UINT64_MAX);},false,0);
  expect([]{put64(header+40,2);},false,0);
  expect([]{put64(header+48,511);},false,0);
  expect([]{put64(entries+32,1);},false,0);
  expect([]{put64(entries+40,UINT64_MAX);},false,0);
  expect([]{entries[0]=0;},false,0);
  expect([]{memcpy(entries+128,entries,128);},false,0);
  expect([]{memcpy(entries+128,entries,128);put64(entries+40,100);put64(entries+128+32,101);},false,0);
  expect([]{failRead=true;},false,0);
  expect([]{manifest[0]^=1;},true,1);
  expect([]{put32(manifest+12,5);},true,2);
  expect([]{manifest[4064]^=1;},true,3,false);
  expect([]{put64(manifest+16,UINT64_MAX);},true,4);
  expect([]{put64(manifest+24+32,0);},true,4);
  expect([]{put64(manifest+24+40,UINT64_MAX-511);},true,4);
  expect([]{put64(manifest+24+40,512+1);},true,4);
  expect([]{put64(manifest+24+128+32,8192);},true,6);
  expect([]{strcpy(reinterpret_cast<char *>(manifest+24+128),"OS");},true,5);
  expect([]{memset(manifest+24,'A',32);},true,5);
  expect([]{manifest[24]='\n';},true,5);
  expect([]{manifest[24]=0;},true,5);
  expect([]{put32(manifest+24+48,4096);},true,7);
  expect([]{put32(manifest+24+52,0);},true,7);
  // A final physical 4K read may include padding, but cannot enter another window.
  expect([]{put64(manifest+24+40,4096+512);put64(manifest+24+128+32,8192);},true,6);
  // Version 2: data objects (flags 3, 4096-byte blocks) are kept apart from the windows.
  auto object=[](unsigned slot,const char *name,uint64_t offset,uint64_t size){
    uint8_t *e=manifest+24+slot*128;memset(e,0,128);strcpy(reinterpret_cast<char *>(e),name);
    put64(e+32,offset);put64(e+40,size);put32(e+48,4096);put32(e+52,3);
  };
  {
    fixture();put32(manifest+8,2);put32(manifest+12,4);
    object(2,"OS.vroot",40960,4064);object(3,"SystemOS.vroot",45056,8192);checksums();
    RootLayout layout;const char *why=nullptr;
    assert(findRootLayout(&layout,&why) && layout.manifestStatus==0 && layout.windows==2 && layout.objects==2);
    assert(!strcmp(layout.object[0].name,"OS.vroot") && layout.object[0].size==4064 && layout.object[1].offset==45056);
  }
  expect([&]{put32(manifest+12,3);object(2,"OS.vroot",40960,4096);},true,7);           // objects need version 2
  expect([&]{put32(manifest+8,2);put32(manifest+12,1);object(0,"OS.vroot",40960,4096);},true,7);  // no window
  expect([&]{put32(manifest+8,2);put32(manifest+12,3);object(2,"OS.vroot",8192,4096);},true,6);   // overlaps a window
  expect([&]{put32(manifest+8,2);put32(manifest+12,3);object(2,"OS",40960,4096);},true,5);        // name taken
  expect([&]{put32(manifest+8,2);put32(manifest+12,9);},true,2);
  expect([&]{put32(manifest+8,2);put32(manifest+12,3);object(2,"OS.vroot",40960,4096);put32(manifest+24+256+48,512);},true,7);
  // Bounded mutation pass checks parser memory safety, not semantic correctness.
  for(unsigned i=0;i<2048;++i) {
    fixture(); unsigned at=(i*313)%4064;manifest[at]^=uint8_t(1+(i%255));checksums();
    RootLayout layout;const char *why=nullptr;(void)findRootLayout(&layout,&why);
  }
  // Dual-system partition selection ("unixnu") and fail-closed safety checks.
  auto setPart=[](unsigned slot,uint64_t firstLba,uint64_t lastLba,const char *name){
    uint8_t *e=entries+slot*128; memset(e,0,128);
    e[0]=uint8_t(slot+1); e[16]=uint8_t(slot+2);
    put64(e+32,firstLba); put64(e+40,lastLba);
    for(size_t i=0;name[i] && i<36;++i) e[56+2*i]=static_cast<uint8_t>(name[i]);
  };
  {
    // Dual-partition GPT: userdata holds Android F2FS/non-SHNGROOT bytes, unixnu holds valid SHNGROOT v2.
    fixture();
    put64(entries+40,200);
    memset(manifest,0,sizeof(manifest));
    manifest[1024]=0x10; manifest[1025]=0x20; manifest[1026]=0xf5; manifest[1027]=0xf2; // F2FS magic in userdata
    setPart(1,201,506,"unixnu");
    altPart=201;
    memcpy(altManifest,"SHNGROOT",8); put32(altManifest+8,2); put32(altManifest+12,4); put64(altManifest+16,65536);
    for(unsigned i=0;i<2;++i) {
      uint8_t *e=altManifest+24+i*128; strcpy(reinterpret_cast<char *>(e),i?"SystemOS":"OS");
      put64(e+32,4096+i*16384); put64(e+40,8192+512); put32(e+48,512); put32(e+52,1);
    }
    auto altObj=[](unsigned slot,const char *name,uint64_t offset,uint64_t size){
      uint8_t *e=altManifest+24+slot*128; memset(e,0,128); strcpy(reinterpret_cast<char *>(e),name);
      put64(e+32,offset); put64(e+40,size); put32(e+48,4096); put32(e+52,3);
    };
    altObj(2,"OS.vroot",40960,4064); altObj(3,"SystemOS.vroot",45056,8192);
    SHA256(altManifest,4064,altManifest+4064);
    put32(header+88,rootCrc32(entries,32*128)); put32(header+16,rootCrc32(header,92,true));
    RootLayout layout; const char *why=nullptr;
    assert(findRootLayout(&layout,&why,"unixnu"));
    assert(layout.userdataFirst==201 && layout.userdataLast==506 && layout.manifestStatus==0);
    assert(layout.windows==2 && layout.objects==2 && !strcmp(gRootDiagnostic.partition,"unixnu"));
    // Default "userdata" still selects userdata (which has no SHNGROOT manifest -> manifestStatus==1).
    assert(findRootLayout(&layout,&why) && layout.userdataFirst==8 && layout.userdataLast==200 && layout.manifestStatus==1);
  }
  {
    // Fail-closed: requesting "unixnu" when only "userdata" exists MUST fail and never fall back to userdata.
    fixture();
    RootLayout layout; const char *why=nullptr;
    assert(!findRootLayout(&layout,&why,"unixnu") && layout.windows==0 && reads==2);
  }
  {
    // Prefix-collision and UTF-16LE high-byte rejection.
    fixture(); setPart(1,201,506,"unixnu2"); put64(entries+40,200); checksums();
    RootLayout layout; const char *why=nullptr;
    assert(!findRootLayout(&layout,&why,"unixnu"));
    fixture(); setPart(1,201,506,"unixnu"); put64(entries+40,200);
    entries[128+56+2*6]=0; entries[128+57+2*6]=1; // U+0100 after "unixnu"
    checksums();
    assert(!findRootLayout(&layout,&why,"unixnu"));
    fixture(); setPart(1,201,506,"unixn"); put64(entries+40,200); checksums();
    assert(!findRootLayout(&layout,&why,"unixnu"));
  }
  {
    // Duplicate "unixnu" partition rejection.
    fixture(); put64(entries+40,100);
    setPart(1,101,250,"unixnu"); setPart(2,251,506,"unixnu"); checksums();
    RootLayout layout; const char *why=nullptr;
    assert(!findRootLayout(&layout,&why,"unixnu"));
  }
  {
    // Exact 36-character GPT partition name (maximum length, no trailing NUL in GPT entry).
    fixture(); put64(entries+40,200);
    const char *maxName="unixnu_0123456789_0123456789_0123456";
    assert(strlen(maxName)==36);
    setPart(1,201,506,maxName); altPart=201; memcpy(altManifest,manifest,4096); checksums();
    RootLayout layout; const char *why=nullptr;
    assert(findRootLayout(&layout,&why,maxName) && layout.userdataFirst==201 && layout.manifestStatus==0);
  }
  {
    // Invalid partition names fail closed before any GPT read.
    fixture(); RootLayout layout; const char *why=nullptr;
    assert(!findRootLayout(&layout,&why,nullptr) && reads==0);
    assert(!findRootLayout(&layout,&why,"") && reads==0);
    assert(!findRootLayout(&layout,&why,"unixnu\n") && reads==0);
    assert(!findRootLayout(&layout,&why,"unixnu\x80") && reads==0);
    assert(!findRootLayout(&layout,&why,"unixnu_0123456789_0123456789_01234567") && reads==0); // 37 chars
  }
  {
    // Exact sheng 120 GiB dual-system geometry check (userdata 3094592..32549631, unixnu 32549632..64006911).
    fixture();
    put64(header+32,64007167ULL); put64(header+40,6ULL); put64(header+48,64007162ULL);
    userdata=3094592ULL; put64(entries+32,userdata); put64(entries+40,32549631ULL);
    altPart=32549632ULL; setPart(1,altPart,64006911ULL,"unixnu");
    memcpy(altManifest,manifest,4096);
    put64(altManifest+16,17616076800ULL); // ~16.4 GiB macOS root image fits inside 120 GiB unixnu
    SHA256(altManifest,4064,altManifest+4064);
    put32(header+88,rootCrc32(entries,32*128)); put32(header+16,rootCrc32(header,92,true));
    RootLayout layout; const char *why=nullptr;
    assert(findRootLayout(&layout,&why,"unixnu") && layout.manifestStatus==0);
    assert(layout.userdataFirst==32549632ULL && layout.userdataLast==64006911ULL);
    assert((layout.userdataLast-layout.userdataFirst+1)*4096ULL==128849018880ULL);
    // Reject manifest imageBytes exceeding 120 GiB unixnu capacity by 1 block.
    put64(altManifest+16,128849018880ULL+4096ULL);
    SHA256(altManifest,4064,altManifest+4064);
    assert(findRootLayout(&layout,&why,"unixnu") && layout.manifestStatus==4 && layout.windows==0);
  }
  if(argc==2) {
    fixture();std::ifstream f(argv[1],std::ios::binary);f.read(reinterpret_cast<char *>(manifest),4096);assert(f.gcount()==4096);
    userdata=0x2f3840;put64(entries+32,userdata);put64(entries+40,0x3d0abfa);
    put64(header+32,0x3d0abff);put64(header+48,0x3d0abfa);
    // Only the synthetic GPT is rechecksummed. Preserve the actual on-host manifest hash.
    put32(header+88,rootCrc32(entries,4096));put32(header+16,rootCrc32(header,92,true));
    RootLayout layout;const char *why=nullptr;
    assert(findRootLayout(&layout,&why) && layout.manifestStatus==0 && layout.windows==2);
    printf("PASS: existing root image's 4096-byte manifest, OS=%llu SystemOS=%llu; synthetic GPT uses recorded geometry, no full-image rehash\n",
           (unsigned long long)layout.window[0].size,(unsigned long long)layout.window[1].size);
  }
  puts("PASS: GPT CRC/geometry/partition faults, manifest hashes/names/attributes/overlap/overflow, version 2 objects, 2048 bounded mutations");
}
