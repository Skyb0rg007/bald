// Dump LLVM's lazy YAML node walk for NUL-separated cases on stdin.
#include "llvm/ADT/SmallString.h"
#include "llvm/Support/YAMLParser.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"
#include <iostream>
#include <iterator>
#include <string>
using namespace llvm;
static const char *Begin, *End;
static std::string Out;
static std::string esc(StringRef S) {
  std::string R;
  for (unsigned char C : S) {
    if (C == '\\') R += "\\\\";
    else if (C < 0x20 || C == 0x7f) { char B[8]; snprintf(B, 8, "\\x%02x", C); R += B; }
    else R += C;
  }
  return R;
}
static std::string off(const char *P) {
  if (!P || P < Begin || P > End) return "?";
  return std::to_string(P - Begin);
}
static void dump(yaml::Node *N, int D) {
  std::string Pad = std::to_string(D) + "|";
  if (!N) { Out += Pad + "nullptr\n"; return; }
  Out += Pad + "@" + off(N->getSourceRange().Start.getPointer()) + " a=" + esc(N->getAnchor()) + " t=" + esc(N->getRawTag()) + " ";
  switch (N->getType()) {
  case yaml::Node::NK_Null: Out += "null\n"; break;
  case yaml::Node::NK_Scalar: {
    auto *S = cast<yaml::ScalarNode>(N);
    SmallString<64> St;
    StringRef Raw = S->getRawValue();
    Out += "scalar raw=" + esc(Raw) + "\n";
    StringRef V = S->getValue(St);
    Out += Pad + "  value=" + esc(V) + "\n";
    break;
  }
  case yaml::Node::NK_BlockScalar: Out += "block value=" + esc(cast<yaml::BlockScalarNode>(N)->getValue()) + "\n"; break;
  case yaml::Node::NK_Alias: Out += "alias " + esc(cast<yaml::AliasNode>(N)->getName()) + "\n"; break;
  case yaml::Node::NK_Mapping:
    Out += "map\n";
    for (auto &KV : *cast<yaml::MappingNode>(N)) {
      Out += Pad + "  kv @" + off(KV.getSourceRange().Start.getPointer()) + "\n";
      dump(KV.getKey(), D + 2);
      dump(KV.getValue(), D + 2);
    }
    Out += Pad + "end\n";
    break;
  case yaml::Node::NK_Sequence:
    Out += "seq\n";
    for (auto &E : *cast<yaml::SequenceNode>(N)) dump(&E, D + 1);
    Out += Pad + "end\n";
    break;
  default: Out += "kind?\n";
  }
}
static std::string Err;
static void diag(const SMDiagnostic &D, void *) {
  if (Err.empty()) Err = D.getMessage().str() + "@" + off(D.getLoc().getPointer());
}
int main() {
  std::string All((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
  size_t Pos = 0;
  while (Pos <= All.size()) {
    size_t Next = All.find('\0', Pos);
    if (Next == std::string::npos) break;
    std::string Case = All.substr(Pos, Next - Pos);
    Pos = Next + 1;
    // Exact-size heap copy so reads past the end are caught by tools.
    char *Buf = new char[Case.size() + 1];
    memcpy(Buf, Case.data(), Case.size());
    Buf[Case.size()] = 0;
    Begin = Buf; End = Buf + Case.size();
    Out.clear(); Err.clear();
    {
      SourceMgr SM;
      SM.setDiagHandler(diag, nullptr);
      yaml::Stream S(StringRef(Buf, Case.size()), SM);
      int Docs = 0;
      for (yaml::document_iterator DI = S.begin(), DE = S.end(); DI != DE && Docs < 50; ++DI, ++Docs) {
        Out += "doc\n";
        dump(DI->getRoot(), 1);
      }
      Out += std::string("failed=") + (S.failed() ? "1" : "0") + " " + Err + "\n";
    }
    delete[] Buf;
    std::cout << Out << '\0';
  }
}
