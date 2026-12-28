package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Bait passwords. Every visitor finds passwords made for it alone, so one that comes
// back somewhere else says who took it. Nothing is stored: a password follows from a
// secret of this installation (BAIT_SEED), the visitor's address and the place it lies
// in, and its last digit says which place. Without BAIT_SEED the fixed ones stay.
//
// The shell (patches/beelzebub), the decoys (lures) and the brain carry this same file;
// scripts/test_baitpw.py checks that.

// baitPlaces is where they lie. Only add at the end, ten at most: the position is in
// the passwords already handed out.
var baitPlaces = []string{"web", "bank", "mysql", "btc", "ps", "app", "es", "docker", "nas"}

// baitKeys is what each one opens at the first try, and for whom: the names written
// next to it.
var baitKeys = map[string]struct{ doors, users []string }{
	"web":    {[]string{"mail"}, []string{"billing_app", "wp_admin", "billing"}},
	"bank":   {[]string{"mail"}, []string{"accounting"}},
	"btc":    {[]string{"btc"}, []string{"backup"}},
	"ps":     {[]string{"ssh"}, []string{"backup"}},
	"app":    {[]string{"mail"}, []string{"billing"}},
	"es":     {[]string{"mail"}, []string{"billing"}},
	"docker": {[]string{"mail"}, []string{"billing"}},
}

var baitWords = strings.Fields(`
Amber Angle Apple Arrow Aspen Atlas Bacon Badge Baker Basil Beach Berry Birch Blade Blaze Bloom
Board Boost Brass Bread Brick Brook Brush Cabin Cable Camel Candy Canoe Cargo Cedar Chain Chalk
Charm Chess Chest Chief Cider Civic Cliff Clock Cloud Clove Coach Coast Cobra Comet Coral Crane
Creek Crown Crust Daisy Dance Delta Diner Dozen Draft Dream Drift Drill Eagle Earth Ember Fable
Fairy Feast Fence Ferry Field Finch Flame Flask Fleet Flint Flora Flour Flute Focal Forge Forum
Frame Frost Fruit Giant Glass Globe Glove Grain Grape Grass Green Grove Guide Hazel Heart Hedge
Heron Honey Horse Hotel House Ivory Jelly Jewel Jolly Juice Karma Kayak Lance Larch Laser Latte
Ledge Lemon Light Lilac Linen Lodge Lotus Lucky Lunar Magic Mango Manor Maple March Marsh Mason
Medal Melon Merit Metal Metro Mocha Model Moose Motor Mount Mouse Music Night Noble North Novel
Oasis Ocean Olive Opera Orbit Otter Paint Panda Panel Paper Party Pasta Patio Peach Pearl Pedal
Penny Piano Pilot Pixel Pizza Plant Plate Plaza Polar Poppy Porch Prism Punch Queen Quiet Quilt
Radar Radio Ranch Raven Ridge River Robin Rocky Rover Royal Rusty Saint Salsa Scale Scarf Scout
Shade Shark Sheep Shelf Shell Shine Shore Sigma Silky Skate Slate Smile Smoke Snack Solar Sonic
South Space Spark Spice Spoon Sport Squad Stamp Steam Steel Stone Storm Sugar Sunny Swift Table
Tango Thorn Tiger Toast Topaz Torch Tower Trail Train Trout Truck Tulip Unity Urban Valve Vapor
Venus Villa Vinyl Viola Vista Vocal Wagon Waltz Water Whale Wheat Wheel Windy World Yacht Zebra`)

const baitMarks = "!-._"

var reBaitPW = regexp.MustCompile(`[A-Z][a-z]{4}[!._-][A-Z][a-z]{4}[0-9]{4}`)

// baitSeed is the installation's secret, or "" when it has none worth the name.
func baitSeed() string {
	if s := strings.TrimSpace(os.Getenv("BAIT_SEED")); len(s) >= 16 {
		return s
	}
	return ""
}

// baitVisitor is who counts as one visitor: an address, or the /64 of an IPv6 one.
func baitVisitor(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap().WithZone(""); a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

func baitSum(seed string, parts ...string) []byte {
	m := hmac.New(sha256.New, []byte(seed))
	m.Write([]byte(strings.Join(parts, "|")))
	return m.Sum(nil)
}

// baitPW is the password ip finds in place: 15 characters, "" without a seed.
func baitPW(seed, ip, place string) string {
	n := slices.Index(baitPlaces, place)
	if seed == "" || ip == "" || n < 0 {
		return ""
	}
	h := baitSum(seed, "pw", baitVisitor(ip), place)
	num := 1000 + binary.BigEndian.Uint32(h[4:])%1000
	head := baitWords[h[0]] + string(baitMarks[h[1]%4]) + baitWords[h[2]] + strconv.Itoa(int(num))[1:]
	return head + strconv.Itoa((baitTail(seed, head)+n)%10)
}

func baitTail(seed, head string) int { return int(baitSum(seed, "tail", head)[0]) % 10 }

// baitShaped: pw is made like ours, whoever the installation is.
func baitShaped(pw string) bool {
	return len(pw) == 15 && reBaitPW.MatchString(pw) && slices.Contains(baitWords, pw[:5]) && slices.Contains(baitWords, pw[6:11])
}

// baitPlace is the place pw was left in, "" when it is not one of ours.
func baitPlace(seed, pw string) string {
	if seed == "" || !baitShaped(pw) {
		return ""
	}
	if n := (int(pw[14]-'0') - baitTail(seed, pw[:14]) + 10) % 10; n < len(baitPlaces) {
		return baitPlaces[n]
	}
	return ""
}

// baitOwner is which of the visitors pw was made for, "" when none.
func baitOwner(seed, pw string, visitors []string) string {
	place := baitPlace(seed, pw)
	if place == "" {
		return ""
	}
	for _, ip := range visitors {
		if baitPW(seed, ip, place) == pw {
			return ip
		}
	}
	return ""
}

// baitOpens: a planted password lets its user in through this door.
func baitOpens(seed, door, user, pw string) bool {
	k := baitKeys[baitPlace(seed, pw)]
	user, _, _ = strings.Cut(strings.ToLower(user), "@")
	return slices.Contains(k.doors, door) && slices.Contains(k.users, user)
}
