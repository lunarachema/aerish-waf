package main

// Temporary bans for all engines together, when they have a Redis (RATE_LIMIT_REDIS_URL).
// Without it an attacker has as many attempts as there are engines, and a restart forgets
// him.
//
// No visitor waits for this: attacks are counted in memory as before and handed to one
// worker, which tells Redis and reads the list of all bans every two seconds. A ban counts
// everywhere within that time, and so does its end. While Redis is away every engine bans
// for itself, and tells the others afterwards.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	banRefresh = 2 * time.Second
	// maxSharedBans bounds what every engine reads each time.
	maxSharedBans = 10000
	banTimeout    = 2 * time.Second
	banPipeline   = 200 // questions to Redis at once
)

// redisBanLua counts attacks of one address and bans it at the limit. The bans are one hash
// (KEYS[1]), by address; a value is "until since blocks reason ip" in milliseconds of
// Redis' clock. It returns 1 when the address is banned.
const redisBanLua = `
local now_parts = redis.call('TIME')
local now_ms = (tonumber(now_parts[1]) * 1000) + math.floor(tonumber(now_parts[2]) / 1000)
local attacks, window, limit, duration, age = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4]), tonumber(ARGV[5])
local old = redis.call('HGET', KEYS[1], ARGV[6])
if old and tonumber(string.match(old, '^%d+')) > now_ms then return 1 end
local count = redis.call('INCRBY', KEYS[2], attacks)
if count == attacks then redis.call('PEXPIRE', KEYS[2], window) end
if count < limit or not old and redis.call('HLEN', KEYS[1]) >= tonumber(ARGV[9]) then return 0 end
redis.call('HSET', KEYS[1], ARGV[6], string.format('%.0f %.0f %d %s %s', now_ms + duration, now_ms - age, count, ARGV[7], ARGV[8]))
if redis.call('PTTL', KEYS[1]) < duration then redis.call('PEXPIRE', KEYS[1], duration) end
redis.call('DEL', KEYS[2])
return 1
`

// redisBanListLua returns address, milliseconds left and value of every ban, and removes
// those that are over. Before them comes the mark of this Redis (KEYS[2]): when it is another
// one than last time, Redis has lost its data, and a missing ban was not lifted.
const redisBanListLua = `
redis.call('SET', KEYS[2], ARGV[1], 'NX')
redis.call('PEXPIRE', KEYS[2], 86400000)
local now_parts = redis.call('TIME')
local now_ms = (tonumber(now_parts[1]) * 1000) + math.floor(tonumber(now_parts[2]) / 1000)
local all, out = redis.call('HGETALL', KEYS[1]), {redis.call('GET', KEYS[2])}
for i = 1, #all, 2 do
  local left = (tonumber(string.match(all[i + 1], '^%d+')) or 0) - now_ms
  if left <= 0 then
    redis.call('HDEL', KEYS[1], all[i])
  else
    out[#out + 1] = all[i]
    out[#out + 1] = string.format('%.0f', left)
    out[#out + 1] = all[i + 1]
  end
end
return out
`

// attackCount is what the worker still has to tell Redis about one address.
type attackCount struct {
	attacks                 int
	limit                   int
	window, duration, since time.Duration // since: how long ago the ban began
	ip, reason              string
}

type sharedBans struct {
	client    *redis.Client
	tryAgain  func() // finds out whether a Redis that was away is back
	bans      *banList
	settings  func() *engineSettings
	key       string
	ban, read *redis.Script
	note      func(error)
	every     time.Duration

	mu      sync.Mutex
	attacks map[string]*attackCount // by addressKey
	lifted  map[string]bool         // still to be lifted in Redis
	wake    chan struct{}

	talking sync.Mutex // one conversation at a time, so that a list read before a lift is not used after it
	full    bool       // Redis holds as many bans as it may; guarded by talking
	mark    string     // of the Redis that was read last; guarded by talking
	stop    chan struct{}
	stopped chan struct{}
}

// shareBans starts the exchange with the other engines. It returns nil without a Redis.
func shareBans(rates sharedRateStore, bans *banList, settings func() *engineSettings) *sharedBans {
	store, ok := rates.(*redisRateStore)
	if !ok || store == nil {
		return nil
	}
	// The braces keep all keys of the bans in one place of a Redis cluster.
	s := &sharedBans{
		client: store.client, tryAgain: store.tryAgain, bans: bans, settings: settings, key: store.prefix + ":{bans}", note: store.noteBanError, every: banRefresh,
		ban: redis.NewScript(redisBanLua), read: redis.NewScript(redisBanListLua),
		attacks: map[string]*attackCount{}, lifted: map[string]bool{},
		wake: make(chan struct{}, 1), stop: make(chan struct{}), stopped: make(chan struct{}),
	}
	bans.mu.Lock()
	bans.shared = s
	bans.mu.Unlock()
	go s.run()
	return s
}

func (s *sharedBans) close() {
	if s != nil {
		close(s.stop)
		<-s.stopped
	}
}

// count notes attacks of an address for the worker. It never waits.
func (s *sharedBans) count(key string, a attackCount) {
	if a.reason = strings.Join(strings.Fields(a.reason), "_"); a.reason == "" {
		a.reason = "attack" // it is one word in Redis
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if have := s.attacks[key]; have != nil {
		a.attacks += have.attacks
	} else if len(s.attacks) >= maxSharedBans {
		return // this engine still counts it for itself
	}
	s.attacks[key] = &a
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *sharedBans) run() {
	defer close(s.stopped)
	tick := time.NewTicker(s.every)
	defer tick.Stop()
	s.exchange(true)
	for {
		select {
		case <-s.stop:
			return
		case <-tick.C:
			s.tryAgain()
			s.exchange(true)
		case <-s.wake:
			s.exchange(false)
		}
	}
}

// exchange tells Redis what happened here and reads the list of bans, when it is time for
// that or when somebody was banned just now.
func (s *sharedBans) exchange(read bool) {
	s.talking.Lock()
	defer s.talking.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), banTimeout)
	defer cancel()
	if !s.settings().AutoBan.Enabled {
		s.takeAttacks()
		return
	}
	err := s.sendLifts(ctx)
	if err == nil {
		if read && !s.full {
			s.bans.unshared(s.count)
		}
		var banned bool
		banned, err = s.sendAttacks(ctx)
		read = read || banned
	}
	if err == nil && read {
		err = s.readBans(ctx)
	}
	if err != nil {
		s.note(err)
	}
}

func (s *sharedBans) takeAttacks() map[string]*attackCount {
	s.mu.Lock()
	defer s.mu.Unlock()
	attacks := s.attacks
	s.attacks = map[string]*attackCount{}
	return attacks
}

// sendAttacks reports whether an address is banned now. What cannot be sent is forgotten:
// this engine counted it, and tells about its own bans again.
func (s *sharedBans) sendAttacks(ctx context.Context) (banned bool, err error) {
	attacks := s.takeAttacks()
	if len(attacks) == 0 {
		return false, nil
	}
	if err := s.ban.Load(ctx, s.client).Err(); err != nil {
		return false, err
	}
	pipe := s.client.Pipeline()
	send := func() error {
		answers, err := pipe.Exec(ctx)
		for _, a := range answers {
			if n, err := a.(*redis.Cmd).Int(); err == nil && n == 1 {
				banned = true
			}
		}
		return err
	}
	for key, a := range attacks {
		digest := sha256.Sum256([]byte(key))
		s.ban.EvalSha(ctx, pipe, []string{s.key, s.key + ":" + hex.EncodeToString(digest[:])},
			a.attacks, a.window.Milliseconds(), a.limit, a.duration.Milliseconds(), a.since.Milliseconds(), key, a.reason, a.ip, maxSharedBans)
		if pipe.Len() >= banPipeline {
			if err := send(); err != nil {
				return banned, err
			}
		}
	}
	if pipe.Len() == 0 {
		return banned, nil
	}
	return banned, send()
}

func (s *sharedBans) readBans(ctx context.Context) error {
	answer, err := s.read.Run(ctx, s.client, []string{s.key, s.key + ":mark"}, newRequestID()).StringSlice()
	if err != nil {
		return err
	}
	if len(answer)%3 != 1 {
		return errors.New("the list of bans in Redis cannot be read")
	}
	lost := s.mark != "" && s.mark != answer[0]
	s.mark, answer = answer[0], answer[1:]
	bans := make(map[string]offender, len(answer)/3)
	now := s.bans.now()
	for i := 0; i < len(answer); i += 3 {
		left, err := strconv.ParseInt(answer[i+1], 10, 64)
		var until, since int64
		o := offender{shared: true, until: now.Add(time.Duration(left) * time.Millisecond)}
		if _, scanErr := fmt.Sscanf(answer[i+2], "%d %d %d %s %s", &until, &since, new(int), &o.reason, &o.ip); err != nil || scanErr != nil || net.ParseIP(o.ip) == nil {
			continue
		}
		o.since = time.UnixMilli(since)
		bans[answer[i]] = o
	}
	s.full = len(bans) >= maxSharedBans
	s.bans.adopt(bans, lost)
	if lost {
		s.bans.unshared(s.count)
	}
	return nil
}

// lift ends a ban for all engines. When Redis is away the worker tries again until it is
// back, and the ban does not return to this engine.
func (s *sharedBans) lift(key string) (known bool) {
	s.mu.Lock()
	s.lifted[key] = true
	delete(s.attacks, key)
	s.mu.Unlock()
	s.talking.Lock()
	defer s.talking.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), banTimeout)
	defer cancel()
	known, _ = s.client.HExists(ctx, s.key, key).Result()
	if err := s.sendLifts(ctx); err != nil {
		s.note(err)
	}
	return known
}

// sendLifts needs talking.
func (s *sharedBans) sendLifts(ctx context.Context) error {
	s.mu.Lock()
	keys := make([]string, 0, len(s.lifted))
	for key := range s.lifted {
		keys = append(keys, key)
	}
	s.mu.Unlock()
	for _, key := range keys {
		digest := sha256.Sum256([]byte(key))
		pipe := s.client.TxPipeline()
		pipe.HDel(ctx, s.key, key)
		pipe.Del(ctx, s.key+":"+hex.EncodeToString(digest[:]))
		if _, err := pipe.Exec(ctx); err != nil {
			return err
		}
		s.mu.Lock()
		delete(s.lifted, key)
		s.mu.Unlock()
	}
	return nil
}

// ---- The side of the list in memory ------------------------------------------------

// unshared hands bans of this engine that the others do not know to tell.
func (b *banList) unshared(tell func(key string, a attackCount)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for key, o := range b.offenders {
		if o.banned(now) && !o.shared {
			// As many attacks as the limit, so it is a ban at once.
			tell(key, attackCount{attacks: 1, limit: 1, window: time.Minute, duration: o.until.Sub(now), since: now.Sub(o.since), ip: o.ip, reason: o.reason})
		}
	}
}

// adopt makes the list of all engines the one of this engine. A ban that was known to all
// and is missing now was lifted somewhere, unless Redis has lost everything: then this engine
// tells it again.
func (b *banList) adopt(bans map[string]offender, lost bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for key, o := range b.offenders {
		if _, still := bans[key]; still || !o.shared {
			continue
		}
		if lost {
			o.shared = false
		} else {
			delete(b.offenders, key)
		}
	}
	for key, ban := range bans {
		o := b.offenders[key]
		if o == nil {
			if len(b.offenders) >= maxOffenders && !b.forget(now, 0) {
				continue
			}
			o = &offender{windowStart: now}
			b.offenders[key] = o
		}
		o.ip, o.since, o.until, o.reason, o.shared = ban.ip, ban.since, ban.until, ban.reason, true
	}
}
