package subconv

import (
	"strings"
	"unicode"
)

type importRegion struct {
	code, label string
	names       []string // matched as substrings, case-insensitive
}

// Ordered so that longer, more specific names win (香港 before 港).
var importRegions = []importRegion{
	{"HK", "香港", []string{"香港", "hong kong", "hongkong"}},
	{"TW", "台湾", []string{"台湾", "臺灣", "台灣", "taiwan"}},
	{"MO", "澳门", []string{"澳门", "澳門", "macau", "macao"}},
	{"JP", "日本", []string{"日本", "东京", "東京", "大阪", "japan", "tokyo", "osaka"}},
	{"KR", "韩国", []string{"韩国", "韓國", "首尔", "korea", "seoul"}},
	{"SG", "新加坡", []string{"新加坡", "狮城", "singapore"}},
	{"US", "美国", []string{"美国", "美國", "洛杉矶", "硅谷", "united states", "america", "los angeles", "silicon valley", "seattle", "new york"}},
	{"CA", "加拿大", []string{"加拿大", "canada"}},
	{"GB", "英国", []string{"英国", "英國", "伦敦", "united kingdom", "britain", "london"}},
	{"DE", "德国", []string{"德国", "德國", "法兰克福", "germany", "frankfurt"}},
	{"FR", "法国", []string{"法国", "法國", "巴黎", "france", "paris"}},
	{"NL", "荷兰", []string{"荷兰", "荷蘭", "阿姆斯特丹", "netherlands", "amsterdam"}},
	{"RU", "俄罗斯", []string{"俄罗斯", "俄羅斯", "莫斯科", "russia", "moscow"}},
	{"AU", "澳大利亚", []string{"澳大利亚", "澳洲", "悉尼", "australia", "sydney"}},
	{"ID", "印尼", []string{"印尼", "印度尼西亚", "印度尼西亞", "indonesia"}},
	{"IN", "印度", []string{"印度", "india", "mumbai"}},
	{"TR", "土耳其", []string{"土耳其", "turkey", "türkiye", "istanbul"}},
	{"MY", "马来西亚", []string{"马来西亚", "malaysia"}},
	{"TH", "泰国", []string{"泰国", "thailand"}},
	{"VN", "越南", []string{"越南", "vietnam"}},
	{"PH", "菲律宾", []string{"菲律宾", "philippines"}},
	{"AR", "阿根廷", []string{"阿根廷", "argentina"}},
	{"BR", "巴西", []string{"巴西", "brazil"}},
	{"AE", "阿联酋", []string{"阿联酋", "迪拜", "dubai", "emirates"}},
	{"CN", "中国", []string{"中国", "china"}},
}

// Two-letter codes recognised as separate upper-case words. Codes that are
// also common words ("IN", "IT", "ID", "IS"...) are left out.
var importRegionCodes = map[string]string{"UK": "GB"}

func init() {
	for _, r := range importRegions {
		switch r.code {
		case "IN", "ID":
			continue
		}
		importRegionCodes[r.code] = r.code
	}
}

// RegionLabel returns the Chinese name of a country code recognised by
// DetectRegion, or "" for any other code.
func RegionLabel(code string) string {
	for _, r := range importRegions {
		if r.code == code {
			return r.label
		}
	}
	return ""
}

// DetectRegion guesses a country code from a node name: a flag emoji first,
// then a known place name, then a stand-alone upper-case code such as HK.
func DetectRegion(name string) string {
	runes := []rune(name)
	for i := 0; i+1 < len(runes); i++ {
		a, b := runes[i], runes[i+1]
		if a >= 0x1F1E6 && a <= 0x1F1FF && b >= 0x1F1E6 && b <= 0x1F1FF {
			code := string(rune('A'+a-0x1F1E6)) + string(rune('A'+b-0x1F1E6))
			if code == "UK" {
				code = "GB"
			}
			return code
		}
	}
	lower := strings.ToLower(name)
	for _, r := range importRegions {
		for _, n := range r.names {
			if strings.Contains(lower, n) {
				return r.code
			}
		}
	}
	for _, word := range strings.FieldsFunc(name, func(r rune) bool { return r > unicode.MaxASCII || !unicode.IsLetter(r) }) {
		if code, ok := importRegionCodes[word]; ok {
			return code
		}
	}
	return ""
}
