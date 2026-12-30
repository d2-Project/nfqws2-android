-- Adaptive circular helpers ported from JagKubarev/vpn-tethering-ultra (vpn-tether.lua).
-- Load after zapret-lib.lua, zapret-antidpi.lua, zapret-auto.lua, and fool-nots.lua.
-- Memory bounds keep long-running Android daemon tables finite across weeks of uptime.

local VT_HINT_TTL = 300
local VT_HINT_MAX_NETS = 256
local VT_NOSA_MAX = 256

local vt_hint_st = {}
local vt_nosa = {}

local function vt_count_entries(tbl)
	local n = 0
	for _ in pairs(tbl) do n = n + 1 end
	return n
end

local function vt_prune_exp(tbl, now, max_entries, get_exp)
	local count = vt_count_entries(tbl)
	if count < max_entries then return end
	local oldest_k, oldest_t
	for k, v in pairs(tbl) do
		local exp = get_exp(v) or 0
		if exp <= now then
			tbl[k] = nil
			count = count - 1
		elseif not oldest_t or exp < oldest_t then
			oldest_k = k
			oldest_t = exp
		end
	end
	if count >= max_entries and oldest_k ~= nil then
		tbl[oldest_k] = nil
	end
end

local function vt_hint_state(desync)
	local k = (desync.arg and desync.arg.key) or ""
	if not vt_hint_st[k] then
		vt_hint_st[k] = { net = {} }
	end
	return vt_hint_st[k]
end

local function vt_ip(desync)
	local d = desync.dis
	if not d then return "" end
	if d.ip then
		return (desync.outgoing and d.ip.ip_dst or d.ip.ip_src) or ""
	elseif d.ip6 then
		return (desync.outgoing and d.ip6.ip6_dst or d.ip6.ip6_src) or ""
	end
	return ""
end

local function vt_hint_net(desync)
	local d = desync.dis
	if not d then return "" end
	if d.ip then
		local a = desync.outgoing and d.ip.ip_dst or d.ip.ip_src
		if a and #a >= 2 then
			return string.sub(a, 1, 1) .. string.char(bitand(string.byte(a, 2), 0xF0))
		end
	elseif d.ip6 then
		local a = desync.outgoing and d.ip6.ip6_dst or d.ip6.ip6_src
		if a and #a >= 4 then
			return string.sub(a, 1, 4)
		end
	end
	return ""
end

-- Count a failure only if the connection started under the host's current strategy
-- so parallel failures do not rotate circular twice back to the broken slot.
function vt_alt_failure(desync, crec)
	local hrec = automate_host_record(desync)
	if not hrec then return false end
	if not crec.vt_n then crec.vt_n = hrec.nstrategy end
	return standard_failure_detector(desync, crec) and crec.vt_n == hrec.nstrategy
end

-- Remember which circular slot rescued a host and promote it for the /12 IPv4
-- (/32 IPv6) subnet for VT_HINT_TTL seconds once two hosts in that net needed it.
function vt_hint(ctx, desync)
	if not desync.dis or not desync.dis.tcp or not desync.track or #desync.dis.payload == 0 then return end
	local crec = automate_conn_record(desync)
	if not crec then return end
	local now = os.time()
	local st = vt_hint_state(desync)
	if desync.outgoing then
		if crec.vt_h or desync.l7payload ~= "tls_client_hello" then return end
		local hrec, host = automate_host_record(desync)
		if not hrec then return end
		crec.vt_h = true
		if hrec.vt_exp and now >= hrec.vt_exp then
			hrec.nstrategy = nil
			hrec.vt_exp = nil
			hrec.vt_tried = nil
		end
		local net = vt_hint_net(desync)
		local e = net ~= "" and st.net[net] or nil
		if e and now >= e.t then
			st.net[net] = nil
			e = nil
		end
		if e and e.c >= 2 and not hrec.vt_exp and not hrec.vt_tried and (hrec.nstrategy or 1) == 1 then
			hrec.nstrategy = e.n
			hrec.vt_exp = e.t
			DLOG("vt_hint: " .. tostring(host) .. " starts from " .. tostring(e.n))
		end
		crec.vt_n = hrec.nstrategy or 1
	elseif crec.vt_h and not crec.vt_ok then
		crec.vt_ok = true
		local hrec, host = automate_host_record(desync)
		if not hrec or not hrec.vt_tried or crec.vt_n ~= hrec.nstrategy then return end
		hrec.vt_tried = nil
		hrec.vt_exp = now + (tonumber(desync.arg.ttl) or VT_HINT_TTL)
		if crec.vt_n == 1 then return end
		st.last = { n = crec.vt_n, t = now + VT_HINT_TTL }
		local net = vt_hint_net(desync)
		if net == "" then return end
		local e = st.net[net]
		if not e or now >= e.t or e.n ~= crec.vt_n then
			if not e then
				vt_prune_exp(st.net, now, VT_HINT_MAX_NETS, function(v) return v.t end)
			end
			e = { n = crec.vt_n, c = 0, h = {}, t = now + VT_HINT_TTL }
			st.net[net] = e
		end
		if host and not e.h[host] then
			e.h[host] = true
			e.c = e.c + 1
		end
		e.t = now + VT_HINT_TTL
		DLOG("vt_hint: " .. tostring(host) .. " opened by " .. tostring(crec.vt_n) .. ", sites in net " .. tostring(e.c))
	end
end

-- synack() wrapper that suppresses fake SYN-ACK for 5 minutes on any destination
-- IP where a connection failed while synack was active.
function vt_synack(ctx, desync)
	if desync.dis and desync.dis.tcp and bitand(desync.dis.tcp.th_flags, TH_SYN + TH_ACK) == TH_SYN then
		local now = os.time()
		local ip = vt_ip(desync)
		local exp = vt_nosa[ip]
		if exp and now < exp then return end
		if exp then vt_nosa[ip] = nil end
		if desync.track and desync.track.lua_state then
			desync.track.lua_state.vt_sa = true
		end
	end
	return synack(ctx, desync)
end

-- Failure detector for circular: backs off vt_synack per IP, ignores HTTP stalls
-- (so HTTP does not push TLS onto slot 3), and tries the last rescuing slot first.
function vt_hint_failure(desync, crec)
	if not vt_alt_failure(desync, crec) then return false end
	local hrec = automate_host_record(desync)
	if not hrec then return false end
	local cur = hrec.nstrategy
	local ct = hrec.ctstrategy
	local ts = desync.track and desync.track.lua_state
	local a = vt_ip(desync)
	local now = os.time()
	if ts and ts.vt_sa and cur and ct and a ~= "" then
		if not vt_nosa[a] then
			vt_prune_exp(vt_nosa, now, VT_NOSA_MAX, function(v) return v end)
		end
		vt_nosa[a] = now + VT_HINT_TTL
		DLOG("vt_synack: off for this address")
		hrec.nstrategy = cur - 1
		return true
	end
	if a ~= "" then vt_nosa[a] = nil end
	if desync.track and desync.track.l7proto == "http" then return false end
	if not crec.vt_h or not cur or not ct then return true end
	local st = vt_hint_state(desync)
	local last = st.last
	local tried = hrec.vt_tried or {}
	local nx
	tried[cur] = true
	if last and last.n <= ct and now < last.t and not tried[last.n] then
		nx = last.n
	end
	for i = 1, ct do
		if not nx and not tried[i] then nx = i end
	end
	if not nx then
		tried = { [cur] = true }
		nx = (cur % ct) + 1
	end
	hrec.vt_tried = tried
	hrec.nstrategy = nx - 1
	return true
end

-- Length-spoofed TLS ClientHello fake (declared length len=4000) for IP-blocked
-- targets and Cloudflare penalty windows. Leaves server discarding the fake via
-- configured fooling while DPI waits for the declared ClientHello length.
function vt_long_hello(ctx, desync)
	direction_cutoff_opposite(ctx, desync)
	if not (desync.dis and desync.dis.tcp and direction_check(desync) and payload_check(desync, "tls_client_hello")) then return end
	if not replay_first(desync) then return end
	local p = desync.reasm_data or desync.dis.payload
	local len = tonumber(desync.arg.len) or 4000
	if len < 64 or len > 16384 then return end
	if not p or #p < 50 or #p >= len or string.byte(p, 1) ~= 22 then return end
	if desync.arg.blob then
		local n = #p
		p = blob(desync, desync.arg.blob)
		if #p < n then p = p .. string.rep("\0", n - #p) end
	end
	if desync.track and desync.track.lua_state then
		desync.track.lua_state.vt_long = len + 5
	end
	local h = len - 4
	rawsend_payload_segmented(desync, string.sub(p, 1, 3) .. string.char(
		math.floor(len / 256), len % 256, 1, 0,
		math.floor(h / 256), h % 256
	) .. string.sub(p, 10))
end

local function vt_long_leave(desync, crec)
	local hrec, host = automate_host_record(desync)
	local cur = hrec and hrec.nstrategy
	if not cur or not hrec.ctstrategy or crec.vt_n ~= cur then return end
	local st = vt_hint_state(desync)
	local net = vt_hint_net(desync)
	local e = net ~= "" and st.net[net] or nil
	if e and e.n == cur and host and e.h[host] then
		e.h[host] = nil
		if e.c > 0 then e.c = e.c - 1 end
		if e.c <= 0 then st.net[net] = nil end
	end
	if st.last and st.last.n == cur then st.last = nil end
	hrec.vt_tried = { [cur] = true }
	hrec.vt_exp = nil
	hrec.nstrategy = (cur % hrec.ctstrategy) + 1
	DLOG("vt_long_reset: " .. tostring(host) .. " froze on " .. tostring(cur) .. ", next " .. tostring(hrec.nstrategy))
end

-- Reset connections stuck past the vt_long_hello length boundary, after >=25s idle,
-- or after freeze=N repeated retransmissions on fallback slots (>=2), so browsers
-- reconnect immediately instead of hanging until timeout.
function vt_long_reset(ctx, desync)
	local st = desync.dis and desync.dis.tcp and desync.outgoing and desync.track and desync.track.lua_state
	if not st or st.vt_rst then return end
	local n = #desync.dis.payload
	local pos = pos_get(desync, 's') - 1
	if n == 0 then return end
	if not st.vt_long then
		if not desync.arg.freeze or not is_retransmission(desync) then return end
		local c = automate_conn_record(desync)
		if not c or not c.vt_ok or (c.vt_n or 1) < 2 or c.failure then return end
	end
	if not is_retransmission(desync) then
		local now = os.time()
		if now - (st.vt_long_t or now) >= 25 then
			st.vt_long_i = pos
			st.vt_long_n = 0
		end
		st.vt_long_t = now
		return
	end
	local crec = automate_conn_record(desync)
	if not crec then return end
	local fr = tonumber(desync.arg.freeze)
	if fr and crec.vt_ok then
		if pos ~= st.vt_fr_i then
			st.vt_fr_i = pos
			st.vt_fr_n = 0
		end
		st.vt_fr_n = st.vt_fr_n + 1
	end
	if fr and (st.vt_fr_n or 0) >= fr then
		vt_long_leave(desync, crec)
	elseif not st.vt_long then
		return
	else
		if pos ~= st.vt_long_i and (pos > st.vt_long or pos + n <= st.vt_long) then return end
		st.vt_long_n = (st.vt_long_n or 0) + 1
		if st.vt_long_n < 2 then return end
	end
	local dis = deepcopy(desync.dis)
	dis.payload = nil
	dis_reverse(dis)
	dis.tcp.th_flags = TH_RST
	dis.tcp.options = nil
	DLOG("vt_long_reset: " .. tostring(pos) .. "+" .. tostring(n) .. " > " .. tostring(st.vt_long or "-") .. ", RST")
	rawsend_dissect(dis, { ifout = desync.ifin })
	st.vt_rst = true
end
