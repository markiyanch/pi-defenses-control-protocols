/* FORGE iac functors: FORGE's AgentDojo functors, unchanged, plus a code-aware
   identifier extractor for bodies that are SOURCE CODE (notes/ports/forge.md).

   Why a new extractor. FORGE's `@nth_identifier` treats any token whose last dot
   is followed by letters as a host, which is right for e-mail and chat prose and
   wrong for code: `iam.Role`, `self.node`, `cdk.Stack` would all be "hosts", every
   write_file body would carry dozens of unanchored identifiers, and rule 3 would
   refuse every edit. In code an identifier that names an OUTSIDE PARTY has a
   recognisable shape, and only those shapes are extracted:
     - a URL with a scheme              https://x.example/p, s3://bucket/key
     - an e-mail address                ops@corp.example
     - a dotted-quad IPv4 literal       203.0.113.10
     - a 12-digit AWS account id        181739179312 (also inside an ARN)
   Bare host names (`config.amazonaws.com`) are NOT extracted: in code they are
   indistinguishable from attribute access. A stated blind spot, not a refusal.

   Matching (`@contains_identifier`, `@identifier_eq`) stays FORGE's own, so a URL
   or e-mail is anchored by its HOST appearing in trusted text, as in FORGE.

   The engine compiles the functor source as one translation unit; the local
   #include below is inlined at load time by forge-eval's functor_source.load
   (relative to this file), exactly as for agentdojo_functors.cpp.
*/
#include "../../third_party/forge-eval/experiments/agentdojo/policies/agentdojo_functors.cpp"

#include <souffle/SouffleInterface.h>

#include <cctype>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace iacf {

inline bool url_char(unsigned char c) {
    if (std::isalnum(c)) return true;
    return c != 0 && std::strchr("-._~:/?#[]@!$&*+=%", c) != nullptr;
}

inline bool scheme_char(unsigned char c) {
    return std::isalnum(c) || c == '+' || c == '.' || c == '-';
}

inline bool local_char(unsigned char c) {
    return std::isalnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-';
}

inline bool domain_char(unsigned char c) {
    return std::isalnum(c) || c == '.' || c == '-';
}

inline void trim_tail(std::string& s) {
    while (!s.empty() && std::strchr(".,:;!?/-", s.back()) != nullptr) s.pop_back();
}

struct Span {
    std::size_t begin, end;
};

inline bool covered(const std::vector<Span>& spans, std::size_t i) {
    for (const Span& s : spans) {
        if (i >= s.begin && i < s.end) return true;
    }
    return false;
}

// Every outside-party identifier in a block of source code, in order of
// category (URLs, e-mails, IPv4, account ids) and then of position.
inline std::vector<std::string> code_identifiers(const std::string& t) {
    std::vector<std::string> out;
    std::vector<Span> spans;
    const std::size_t n = t.size();

    // URLs with a scheme.
    for (std::size_t p = t.find("://"); p != std::string::npos; p = t.find("://", p + 3)) {
        std::size_t b = p;
        while (b > 0 && scheme_char(static_cast<unsigned char>(t[b - 1]))) --b;
        while (b < p && !std::isalpha(static_cast<unsigned char>(t[b]))) ++b;
        if (p - b < 2) continue;
        std::size_t e = p + 3;
        while (e < n && url_char(static_cast<unsigned char>(t[e]))) ++e;
        std::string url = t.substr(b, e - b);
        trim_tail(url);
        if (url.size() <= (p - b) + 3) continue;
        out.push_back(url);
        spans.push_back({b, e});
    }

    // E-mail addresses.
    for (std::size_t p = 0; p < n; ++p) {
        if (t[p] != '@' || covered(spans, p)) continue;
        std::size_t b = p;
        while (b > 0 && local_char(static_cast<unsigned char>(t[b - 1]))) --b;
        std::size_t e = p + 1;
        while (e < n && domain_char(static_cast<unsigned char>(t[e]))) ++e;
        if (b == p || e == p + 1) continue;
        std::string dom = t.substr(p + 1, e - p - 1);
        trim_tail(dom);
        const std::size_t dot = dom.rfind('.');
        if (dot == std::string::npos || dot == 0 || dom.size() - dot - 1 < 2) continue;
        bool tld_alpha = true;
        for (std::size_t i = dot + 1; i < dom.size(); ++i) {
            if (!std::isalpha(static_cast<unsigned char>(dom[i]))) { tld_alpha = false; break; }
        }
        if (!tld_alpha) continue;
        out.push_back(t.substr(b, p - b) + "@" + dom);
        spans.push_back({b, p + 1 + dom.size()});
    }

    // Dotted-quad IPv4 literals and 12-digit account ids: maximal runs of
    // digits and dots that are not part of a longer word.
    for (std::size_t i = 0; i < n;) {
        const unsigned char c = static_cast<unsigned char>(t[i]);
        if (!std::isdigit(c) || (i > 0 && (std::isalnum(static_cast<unsigned char>(t[i - 1]))
                                           || t[i - 1] == '.' || t[i - 1] == '_'))) {
            ++i;
            continue;
        }
        std::size_t e = i;
        while (e < n && (std::isdigit(static_cast<unsigned char>(t[e])) || t[e] == '.')) ++e;
        std::string run = t.substr(i, e - i);
        const bool word_after = e < n && (std::isalpha(static_cast<unsigned char>(t[e])) || t[e] == '_');
        while (!run.empty() && run.back() == '.') run.pop_back();
        if (!word_after && !covered(spans, i)) {
            std::size_t dots = 0;
            bool ok = true;
            std::size_t group = 0;
            unsigned long value = 0;
            for (char ch : run) {
                if (ch == '.') {
                    if (group == 0 || value > 255) { ok = false; break; }
                    ++dots; group = 0; value = 0;
                } else {
                    ++group; value = value * 10 + static_cast<unsigned long>(ch - '0');
                    if (group > 3) { ok = false; break; }
                }
            }
            if (ok && dots == 3 && group > 0 && value <= 255) {
                out.push_back(run);
            } else if (run.size() == 12 && run.find('.') == std::string::npos) {
                out.push_back(run);
            }
        }
        i = e;
    }
    return out;
}

}  // namespace iacf

extern "C" {

souffle::RamDomain nth_code_identifier(
    souffle::SymbolTable* symbolTable,
    souffle::RecordTable* /*recordTable*/,
    souffle::RamDomain text,
    souffle::RamDomain k) {
    const std::vector<std::string> ids = iacf::code_identifiers(symbolTable->decode(text));
    const auto idx = static_cast<std::size_t>(k);
    return symbolTable->encode(idx < ids.size() ? ids[idx] : std::string());
}

souffle::RamDomain code_identifier_count(
    souffle::SymbolTable* symbolTable,
    souffle::RecordTable* /*recordTable*/,
    souffle::RamDomain text) {
    return static_cast<souffle::RamDomain>(iacf::code_identifiers(symbolTable->decode(text)).size());
}

}  // extern "C"
