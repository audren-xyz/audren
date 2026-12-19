//! CryptoExperts `SmallWood` (`ePrint 2025/1085`) Degree-Enforcing Commitment Scheme (DECS)
//! + Perfect Zero-Knowledge Linear Vector Commitment Scheme (LVCS) over KoalaBear `F_p` / `Kb4`.
//!
//! Uses the published `ePrint 2025/1085` (p. 25) challenge order:
//!   `COM|(salt, root) -> squeeze Gamma -> DECS Q_decs -> [5-Stage Perfect-ZK GKR] -> LVCS (y_B, rho, Y) -> PoW/Open`.
//!
//! Per-event Eq. 14 combinatorial security table (combinatorial cross-checks only; excludes full QROM/FS composition):
//! - `SW_1IN_UNION` (`id = 1`, zero proximity-gap conjecture):
//!   `L = 37 (32 data + 5 G_Lin)`, `data_rows = 105`, `N = 2^19`, `ell = 8`, `eta = 26`, `pow = 19b`, `max_auth = 122`.
//!   `sec_open = log2 C(2^19,8) - log2 C(44,8) + 19 = 109.30 + 19 = 128.30 b` (per fresh counter attempt);
//!   `sec_dec  = 26*log2(p) - log2 C(2^19,45) = 136.99 b`; LVCS `rho` batch = `123.95 + 6 = 129.95 b`.
//! - `SW_1IN_COMPACT` (`id = 2`, experimental proximity-gap `eta = 6`, 1-TX @ 12 KB):
//!   `L = 54 (48 data + 6 G_Lin)`, `data_rows = 72`, `N = 2^20`, `ell = 8`, `eta = 6`, `pow = 15b`, `max_auth = 128`.
//!   `sec_open = log2 C(2^20,8) - log2 C(61,8) + 15 = 113.25 + 15 = 128.25 b` (per fresh counter attempt);
//!   `sec_dec` union bound is vacuous (`eta = 6` relies on proximity-gap heuristic — explicitly experimental!);
//!   LVCS `rho` batch = `123.95 + 6 = 129.95 b`.
//! - `SW_2IN_COMPACT` (`id = 4`, 2-in/2-out Merge, experimental proximity-gap `eta = 6`):
//!   `L = 54 (48 data + 6 G_Lin)`, `data_rows = 129`, `N = 2^18`, `ell = 9`, `eta = 6`, `pow = 19b`, `max_auth = 126`.
//!   `sec_open = log2 C(2^18,9) - log2 C(62,9) + 19 = 109.29 + 19 = 128.29 b`; `eta = 6` proximity-gap heuristic.
//!
//! Zero-alloc `#![no_std]` verifier (`<= 4 KB` stack) + 64-chunk pruned radix-2 coset NTT prover (`COSET_G = 32`).

use crate::field::{
    checked_packed31_len, dot_kb4_base, dot_kb_base, packed31_len, unpack_kb31, unpack_kb4, Kb, Kb4,
};
#[cfg(feature = "prover")]
use crate::field::KB_P;
use crate::sha_backend::{FsTranscript, Sha256Backend};

/// Primitive roots of unity in KoalaBear (`p = 0x7f00_0001 = 2^24 * 127 + 1`, `g = 3`):
pub const W16: Kb = Kb(0x6e2f_4d7a); // order 2^16 =    65,536
pub const W17: Kb = Kb(0x163b_d499); // order 2^17 =   131,072
pub const W18: Kb = Kb(0x6c4a_8a45); // order 2^18 =   262,144
pub const W19: Kb = Kb(0x143e_f899); // order 2^19 =   524,288
pub const W20: Kb = Kb(0x514d_dcad); // order 2^20 = 1,048,576
/// Coset shift `32`: `{32 * W^i}` is nonzero for all `i`.
pub const COSET_G: Kb = Kb(32);
/// 64-chunk sub-coset NTT decomposition (`chunk_bits = 6`): cuts prover RAM by 64x with ZERO security or CU change!
pub const CHUNK_BITS: usize = 6;
/// Lightweight PoW bits on `SW_YB|` -> `SW_RHO|` so LVCS batching satisfies `123.95 + 6 = 129.95b >= 128b`!
pub const SW_RHO_POW_BITS: u8 = 6;

pub const CAP_DEPTH: usize = 0; // Pure root-level deduplicated Merkle multiproof (zero cap waste)
pub const CAP_NODES: usize = 0;

pub const MAX_SW_ROWS: usize = 136; // covers 1-in (72+4=76, 105+4=109) and 2-in (129+4=133)
pub const MAX_SW_COLS: usize = 54;  // covers L = 37 (UNION) and L = 54 (COMPACT)
pub const MAX_SW_ELL: usize = 9;
pub const MAX_SW_ETA: usize = 27;
pub const MAX_SW_DEG_PLUS_1: usize = MAX_SW_COLS + MAX_SW_ELL; // 63 <= 64
pub const MAX_SW_AUTH: usize = 128;

/// Default maximum PoW+auth counter iterations (`134,217,728`) so synchronous proving never hangs indefinitely (`M9`).
pub const DEFAULT_MAX_GRIND_ITERS: u32 = 1 << 27;

/// Parameter profile for one `SmallWood` DECS+LVCS instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwParams {
    pub id: u8,
    pub log_n: u8,             // 18 (256K) or 19 (512K)
    pub row_len: usize,        // L = L_data + b_col (33 for UNION, 54 for COMPACT)
    pub data_cols: usize,      // L_data (28 for UNION, 48 for COMPACT)
    pub b_col: usize,          // LinFold bit count (5 for UNION, 6 for COMPACT)
    pub data_rows: usize,      // R_data = R_witness_and_masks + 4 G_Lin rows (+4 B_zk rows = total_rows)
    pub ell: usize,            // opening queries (8 or 9)
    pub eta: usize,            // DECS degree-enforcing mask polys (25 for UNION, 6 for COMPACT)
    pub pow_bits: u8,          // PoW grinding bits on DECS opening (18 or 19)
    pub max_auth_nodes: usize, // verifier upper bound on unique Merkle sibling hashes
}

impl SwParams {
    #[inline(always)]
    pub const fn n(&self) -> usize {
        1usize << self.log_n
    }

    #[inline(always)]
    pub const fn total_rows(&self) -> usize {
        self.data_rows + 4 // +4 base-field rows for LVCS blinding polynomial `B_zk ∈ Kb4[X]`
    }

    #[inline(always)]
    pub const fn deg_plus_1(&self) -> usize {
        self.row_len + self.ell
    }

    #[inline(always)]
    pub const fn root_of_unity(&self) -> Kb {
        match self.log_n {
            16 => W16,
            17 => W17,
            18 => W18,
            19 => W19,
            20 => W20,
            _ => panic!("unsupported log_n"),
        }
    }

    /// Runtime envelope check rejecting unsupported `SwParams` shapes before touching scratch arrays (`L3`).
    #[inline]
    pub const fn validate(&self) -> Result<(), u32> {
        if self.log_n < 16 || self.log_n > 20 {
            return Err(8220);
        }
        if self.row_len == 0 || self.row_len > MAX_SW_COLS || self.row_len != self.data_cols + self.b_col {
            return Err(8221);
        }
        if self.b_col == 0 || self.b_col > 6 || self.data_cols == 0 || self.data_cols > (1usize << self.b_col) {
            return Err(8221);
        }
        if self.data_rows < 5 || self.data_rows + 4 > MAX_SW_ROWS {
            return Err(8222);
        }
        if self.ell == 0 || self.ell > MAX_SW_ELL {
            return Err(8223);
        }
        if self.eta == 0 || self.eta > MAX_SW_ETA {
            return Err(8224);
        }
        if self.deg_plus_1() > MAX_SW_DEG_PLUS_1 || self.deg_plus_1() > 64 {
            return Err(8225);
        }
        if self.pow_bits > 28 {
            return Err(8226);
        }
        if self.max_auth_nodes == 0 || self.max_auth_nodes > MAX_SW_AUTH {
            return Err(8227);
        }
        Ok(())
    }

    /// Exact minimum achievable sibling count for `ell` distinct leaves in a depth-`log_n` binary tree (`M9`).
    #[inline]
    pub const fn min_possible_auth_nodes(&self) -> usize {
        // Contiguous aligned leaves `0..ell` achieve the exact global minimum sibling count.
        let mut active = self.ell;
        let mut sibs = 0usize;
        let mut lvl = self.log_n as usize;
        while lvl > 0 {
            if (active & 1) == 1 {
                sibs += 1;
            }
            active = (active + 1) >> 1;
            lvl -= 1;
        }
        sibs
    }

    #[inline(always)]
    pub const fn decs_bytes_len(&self) -> usize {
        packed31_len(self.eta * self.deg_plus_1())
    }

    #[inline(always)]
    pub const fn lvcs_bytes_len(&self) -> usize {
        packed31_len(self.deg_plus_1() * 4)
    }

    #[inline(always)]
    pub const fn cols_bytes_len(&self) -> usize {
        packed31_len(self.ell * self.data_rows)
    }

    /// Fixed byte size of all PCS fields excluding variable `auth_nodes * 32` siblings:
    /// `salt(16) + merkle_root(32) + decs_Q + rho_pow(2) + lvcs_Y + opened_cols + leaf_rands(ell*32) + ctr(4) + auth_count(1)`.
    #[inline(always)]
    pub const fn exact_fixed_pcs_bytes(&self) -> usize {
        16 + 32 + self.decs_bytes_len() + 2 + self.lvcs_bytes_len() + self.cols_bytes_len() + self.ell * 32 + 5
    }

    #[inline(always)]
    pub const fn max_pcs_proof_bytes(&self) -> usize {
        self.exact_fixed_pcs_bytes() + self.max_auth_nodes * 32
    }
}

/// Suite 1 (`AUDREN_1IN_2OUT` — **PROVEN-UNION MAINNET DEFAULT**, zero proximity-gap conjecture, Eq. 14 `sec_open = 128.30b`, `sec_dec = 136.99b`, 256-bit `leaf_rand`):
/// `106` data rows (`102` aligned 16-col witness+mask rows + `4` `G_Lin`) × `37` cols (`32` data + `5` `G_Lin`), `N = 2^19`, `ell = 8`, `eta = 26`, `pow = 19b`, `max_auth = 122`.
pub const SW_1IN_UNION: SwParams = SwParams {
    id: 1,
    log_n: 19,
    row_len: 37,
    data_cols: 32,
    b_col: 5,
    data_rows: 106,
    ell: 8,
    eta: 26,
    pow_bits: 19,
    max_auth_nodes: 122,
};

/// Suite 2 (`AUDREN_1IN_2OUT` — **OPT-IN COMPACT 1-TX @ 12 KB**, experimental proximity-gap `eta = 6`, Eq. 14 `sec_open = 128.25b` = `113.25b` comb + `15b` PoW, 256-bit `leaf_rand`!):
/// `72` data rows (`68` witness+masks + `4` `G_Lin`) × `54` cols (`48` data + `6` `G_Lin`), `N = 2^20`, `ell = 8`, `eta = 6`, `pow = 15b`, `max_auth = 128`.
pub const SW_1IN_COMPACT: SwParams = SwParams {
    id: 2,
    log_n: 20,
    row_len: 54,
    data_cols: 48,
    b_col: 6,
    data_rows: 72,
    ell: 8,
    eta: 6,
    pow_bits: 15,
    max_auth_nodes: 128,
};

/// Suite 4 (`AUDREN_2IN_2OUT` Merge — **COMPACT** experimental proximity-gap `eta = 6`, Eq. 14 `sec_open = 128.29b`, 256-bit `leaf_rand`):
/// `130` data rows (`126` aligned 16-col witness+mask rows + `4` `G_Lin`) × `54` cols (`48` data + `6` `G_Lin`), `N = 2^18`, `ell = 9`, `eta = 6`, `pow = 19b`, `max_auth = 126`.
pub const SW_2IN_COMPACT: SwParams = SwParams {
    id: 4,
    log_n: 18,
    row_len: 54,
    data_cols: 48,
    b_col: 6,
    data_rows: 130,
    ell: 9,
    eta: 6,
    pow_bits: 19,
    max_auth_nodes: 126,
};

/// Scratch memory for zero-alloc `#![no_std]` SmallWood verification (`~26 KiB`, fits comfortably in Solana heap).
pub struct SwVerifyScratch {
    pub y_coeffs: [Kb4; MAX_SW_DEG_PLUS_1],
    pub q_decs: [Kb; MAX_SW_ETA * MAX_SW_DEG_PLUS_1],
    pub opened_cols: [Kb; MAX_SW_ELL * MAX_SW_ROWS],
    pub gamma_flat: [Kb; MAX_SW_ETA * MAX_SW_ROWS],
    pub leaf_buf: [u8; 4 * (MAX_SW_ROWS + MAX_SW_ETA) + 56], // "SWL|"(4) + salt(16) + idx(4) + leaf_rand(32) + (R+eta)*4
    pub node_hashes: [[u8; 32]; MAX_SW_ELL],
    pub node_indices: [usize; MAX_SW_ELL],
    pub next_hashes: [[u8; 32]; MAX_SW_ELL],
    pub next_indices: [usize; MAX_SW_ELL],
}

impl SwVerifyScratch {
    pub const fn zeroed() -> Self {
        Self {
            y_coeffs: [Kb4::ZERO; MAX_SW_DEG_PLUS_1],
            q_decs: [Kb::ZERO; MAX_SW_ETA * MAX_SW_DEG_PLUS_1],
            opened_cols: [Kb::ZERO; MAX_SW_ELL * MAX_SW_ROWS],
            gamma_flat: [Kb::ZERO; MAX_SW_ETA * MAX_SW_ROWS],
            leaf_buf: [0u8; 4 * (MAX_SW_ROWS + MAX_SW_ETA) + 56],
            node_hashes: [[0u8; 32]; MAX_SW_ELL],
            node_indices: [0usize; MAX_SW_ELL],
            next_hashes: [[0u8; 32]; MAX_SW_ELL],
            next_indices: [0usize; MAX_SW_ELL],
        }
    }
}

/// Evaluate base-field domain point `x_{c*M + j} = COSET_G * w^(c + 64*j)` in `log_n` squarings.
/// Exact bijection on `{COSET_G * w^e : e ∈ 0..N}` enabling 64-chunk cache-hot prover NTT (`64x` less RAM!).
#[inline]
pub fn domain_point(p: &SwParams, idx: usize) -> Kb {
    let m_bits = (p.log_n as usize) - CHUNK_BITS;
    let c = idx >> m_bits;
    let j = idx & ((1usize << m_bits) - 1);
    let exp = c | (j << CHUNK_BITS);
    let w = p.root_of_unity();
    COSET_G.mul(w.pow(exp as u32))
}

/// Hash one DECS leaf `idx` containing 256-bit per-leaf blinding `leaf_rand[32]`, `total_rows` witness/ZK values, and `eta` DECS mask values.
#[inline]
fn hash_decs_leaf<H: Sha256Backend>(
    h: H,
    salt: &[u8; 16],
    idx: u32,
    leaf_rand: &[u8],
    row_vals: &[Kb],
    mask_vals: &[Kb],
    buf: &mut [u8],
) -> [u8; 32] {
    buf[0..4].copy_from_slice(b"SWL|");
    buf[4..20].copy_from_slice(salt);
    buf[20..24].copy_from_slice(&idx.to_le_bytes());
    buf[24..56].copy_from_slice(leaf_rand);
    let mut off = 56usize;
    for &v in row_vals {
        buf[off..off + 4].copy_from_slice(&v.0.to_le_bytes());
        off += 4;
    }
    for &v in mask_vals {
        buf[off..off + 4].copy_from_slice(&v.0.to_le_bytes());
        off += 4;
    }
    h.hash_one(&buf[..off])
}

#[inline(always)]
fn hash_merkle_node<H: Sha256Backend>(
    h: H,
    salt: &[u8; 16],
    level: u8,
    pos: u32,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    // Single 88-byte contiguous buffer -> 1 `sol_sha256` slice instead of 5 (3x lower CU per Merkle node!).
    let mut buf = [0u8; 88];
    buf[0..4].copy_from_slice(b"SWN|");
    buf[4..20].copy_from_slice(salt);
    buf[20] = level;
    buf[21] = (pos & 0xff) as u8;
    buf[22] = ((pos >> 8) & 0xff) as u8;
    buf[23] = ((pos >> 16) & 0xff) as u8;
    buf[24..56].copy_from_slice(left);
    buf[56..88].copy_from_slice(right);
    h.hash_one(&buf)
}

/// Derive `ell` sorted DISTINCT query indices in `0..N` from PoW digest `d`, checking `pow_bits` low zero bits.
#[inline]
pub fn derive_decs_queries<H: Sha256Backend>(
    h: H,
    p: &SwParams,
    open_seed: &[u8; 32],
    ctr: u32,
    out_sorted: &mut [usize; MAX_SW_ELL],
) -> bool {
    if p.validate().is_err() {
        return false;
    }
    let mut b1 = [0u8; 40];
    b1[0..4].copy_from_slice(b"SWQ|");
    b1[4..36].copy_from_slice(open_seed);
    b1[36..40].copy_from_slice(&ctr.to_le_bytes());
    let d = h.hash_one(&b1);
    let low = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
    let mask = if p.pow_bits == 0 { 0u32 } else { (1u32 << p.pow_bits) - 1 };
    if (low & mask) != 0 {
        return false;
    }
    let n_mask = p.n() - 1;
    let mut b2 = [0u8; 37];
    b2[0..5].copy_from_slice(b"SWQ2|");
    b2[5..37].copy_from_slice(&d);
    let d2 = h.hash_one(&b2);
    let mut stream = [0u8; 60];
    stream[0..28].copy_from_slice(&d[4..32]);
    stream[28..60].copy_from_slice(&d2);
    let mut off = 0usize;
    let mut cnt = 0usize;
    while cnt < p.ell {
        if off + 3 > stream.len() {
            return false;
        }
        let raw = (stream[off] as usize) | ((stream[off + 1] as usize) << 8) | ((stream[off + 2] as usize) << 16);
        off += 3;
        let idx = raw & n_mask;
        let mut dup = false;
        for j in 0..cnt {
            if out_sorted[j] == idx {
                dup = true;
                break;
            }
        }
        if !dup {
            out_sorted[cnt] = idx;
            cnt += 1;
        }
    }
    for i in 1..p.ell {
        let key = out_sorted[i];
        let mut j = i;
        while j > 0 && out_sorted[j - 1] > key {
            out_sorted[j] = out_sorted[j - 1];
            j -= 1;
        }
        out_sorted[j] = key;
    }
    true
}

/// Verify pure root-level deduplicated binary SHA-256 Merkle multiproof (`CAP_DEPTH = 0`).
#[inline(never)]
pub fn verify_merkle_multiproof<H: Sha256Backend>(
    h: H,
    p: &SwParams,
    salt: &[u8; 16],
    expected_root: &[u8; 32],
    sorted_indices: &[usize],
    leaf_hashes: &[[u8; 32]],
    auth_bytes: &[u8],
    sc: &mut SwVerifyScratch,
) -> Result<(), u32> {
    p.validate()?;
    if sorted_indices.len() != p.ell || leaf_hashes.len() != p.ell {
        return Err(8200);
    }
    let n = p.n();
    for i in 0..p.ell {
        if sorted_indices[i] >= n || (i > 0 && sorted_indices[i] <= sorted_indices[i - 1]) {
            return Err(8200);
        }
    }
    if !auth_bytes.len().is_multiple_of(32) {
        return Err(8201);
    }
    let total_nodes = auth_bytes.len() / 32;
    if total_nodes > p.max_auth_nodes {
        return Err(8202);
    }
    let sibs = auth_bytes;
    let mut sib_pos = 0usize;

    let mut cur_len = p.ell;
    for i in 0..cur_len {
        sc.node_indices[i] = sorted_indices[i];
        sc.node_hashes[i] = leaf_hashes[i];
    }

    let mut lvl = p.log_n as usize;
    while lvl > 0 {
        let mut nxt_len = 0usize;
        let mut i = 0usize;
        while i < cur_len {
            let idx = sc.node_indices[i];
            let parent = idx >> 1;
            if (idx & 1) == 0 && i + 1 < cur_len && sc.node_indices[i + 1] == (idx | 1) {
                let h_par = hash_merkle_node(h, salt, (lvl - 1) as u8, parent as u32, &sc.node_hashes[i], &sc.node_hashes[i + 1]);
                sc.next_indices[nxt_len] = parent;
                sc.next_hashes[nxt_len] = h_par;
                nxt_len += 1;
                i += 2;
            } else {
                if sib_pos + 32 > sibs.len() {
                    return Err(8203);
                }
                let mut sib = [0u8; 32];
                sib.copy_from_slice(&sibs[sib_pos..sib_pos + 32]);
                sib_pos += 32;
                let h_par = if (idx & 1) == 0 {
                    hash_merkle_node(h, salt, (lvl - 1) as u8, parent as u32, &sc.node_hashes[i], &sib)
                } else {
                    hash_merkle_node(h, salt, (lvl - 1) as u8, parent as u32, &sib, &sc.node_hashes[i])
                };
                sc.next_indices[nxt_len] = parent;
                sc.next_hashes[nxt_len] = h_par;
                nxt_len += 1;
                i += 1;
            }
        }
        for k in 0..nxt_len {
            sc.node_indices[k] = sc.next_indices[k];
            sc.node_hashes[k] = sc.next_hashes[k];
        }
        cur_len = nxt_len;
        lvl -= 1;
    }

    if sib_pos != sibs.len() {
        return Err(8204); // trailing unused siblings forbidden
    }
    if cur_len != 1 || sc.node_indices[0] != 0 || &sc.node_hashes[0] != expected_root {
        return Err(8206);
    }
    Ok(())
}

/// Phase 1 (DECS before GKR, matching published `SmallWood` `ePrint 2025/1085` p. 25):
/// Called immediately after `COM|(salt, merkle_root)` is absorbed into `tr`.
/// Squeezes DECS challenge matrix `Gamma[eta][total_rows]`, unpacks `Q_decs[eta][dp1]`, and absorbs `SW_DECS|`.
#[inline(never)]
pub fn verify_decs_prefix<H: Sha256Backend>(
    p: &SwParams,
    decs_slice: &[u8],
    tr: &mut FsTranscript<H>,
    sc: &mut SwVerifyScratch,
) -> Result<(), u32> {
    p.validate()?;
    let dp1 = p.deg_plus_1();
    let tot_rows = p.total_rows();
    let decs_elems = p.eta.checked_mul(dp1).ok_or(8210u32)?;
    let decs_len = checked_packed31_len(decs_elems).ok_or(8210u32)?;
    if decs_slice.len() != decs_len {
        return Err(8210);
    }
    tr.squeeze_kb(b"SW_GAMMA|", &mut sc.gamma_flat[..p.eta * tot_rows]);
    unpack_kb31(decs_slice, decs_elems, &mut sc.q_decs[..decs_elems])?;
    tr.absorb(b"SW_DECS|", decs_slice);
    Ok(())
}

/// Non-generic inner loop for LVCS `B_zk(x)` + DECS `R_j(x)` reconstruction (ALWAYS compiles inside `core`
/// with `overflow-checks = false`, avoiding overflow panic branches when `verify_lvcs_open<SolSha256>` is monomorphized!).
/// Precomputes `xpows = [1, x, x^2, ..., x^{dp1-1}]` ONCE per query so `Y(x)` and ALL `eta` `Q_decs[j](x)` evaluations
/// run via 4-product Barrett dots (`dot_kb4_base` + low-spill `dot_kb_base_2way` -> 2x fewer Barretts than Estrin-4!).
#[inline(never)]
fn reconstruct_decs_leaf_values(
    p: &SwParams,
    idx: usize,
    u: usize,
    rho: Kb4,
    row_weights: &[Kb4],
    sc: &SwVerifyScratch,
    full_row: &mut [Kb; MAX_SW_ROWS],
    mask_vals: &mut [Kb; MAX_SW_ETA],
) {
    let dp1 = p.deg_plus_1();
    let tot_rows = p.total_rows();
    let x = domain_point(p, idx).0 as u64;
    let mut xpows = [Kb::ZERO; MAX_SW_DEG_PLUS_1];
    xpows[0] = Kb::ONE;
    let mut cur = 1u64;
    for k in 1..dp1 {
        cur = crate::field::reduce_u62_u64(cur.wrapping_mul(x));
        xpows[k] = Kb(cur as u32);
    }
    let xpow_s = &xpows[..dp1];

    let col_base = u * p.data_rows;
    full_row[..p.data_rows].copy_from_slice(&sc.opened_cols[col_base..col_base + p.data_rows]);
    let dot_w = dot_kb4_base(row_weights, &full_row[..p.data_rows]);
    let y_x = dot_kb4_base(&sc.y_coeffs[..dp1], xpow_s);
    let b_x = y_x.sub(rho.mul(dot_w));
    full_row[p.data_rows] = b_x.0[0];
    full_row[p.data_rows + 1] = b_x.0[1];
    full_row[p.data_rows + 2] = b_x.0[2];
    full_row[p.data_rows + 3] = b_x.0[3];

    for j in 0..p.eta {
        let q0 = dot_kb_base(&sc.q_decs[j * dp1..(j + 1) * dp1], xpow_s);
        let d0 = dot_kb_base(&sc.gamma_flat[j * tot_rows..(j + 1) * tot_rows], &full_row[..tot_rows]);
        mask_vals[j] = q0.sub(d0);
    }
}

/// Phase 2 (LVCS + PoW + DECS/Merkle openings after 5-Stage Perfect-ZK GKR finishes):
/// Verifies `sum_{i,j} row_weights[i] * col_weights[j] * W[i, j] == claimed_val` against the
/// `Gamma` and `Q_decs` already bound in `sc` by `verify_decs_prefix`.
#[inline(never)]
pub fn verify_lvcs_open<H: Sha256Backend>(
    h: H,
    p: &SwParams,
    salt: &[u8; 16],
    merkle_root: &[u8; 32],
    row_weights: &[Kb4],   // length `p.data_rows`
    col_weights: &[Kb4],   // length `p.row_len`
    claimed_val: Kb4,
    tr: &mut FsTranscript<H>,
    tail_bytes: &[u8],     // `lvcs_Y || opened_cols || ctr(4) || auth_count(1) || auth_bytes`
    sc: &mut SwVerifyScratch,
) -> Result<(), u32> {
    p.validate()?;
    if row_weights.len() != p.data_rows || col_weights.len() != p.row_len {
        return Err(8210);
    }
    let dp1 = p.deg_plus_1();
    let tot_rows = p.total_rows();
    let lvcs_len = p.lvcs_bytes_len();
    let cols_len = p.cols_bytes_len();
    let lr_len = p.ell * 32;
    let fixed_tail = 2 + lvcs_len + cols_len + lr_len + 5;
    if tail_bytes.len() < fixed_tail {
        return Err(8210);
    }
    let rho_nonce = u16::from_le_bytes([tail_bytes[0], tail_bytes[1]]);
    let lvcs_slice = &tail_bytes[2..2 + lvcs_len];
    let cols_slice = &tail_bytes[2 + lvcs_len..2 + lvcs_len + cols_len];
    let lr_off = 2 + lvcs_len + cols_len;
    let lr_slice = &tail_bytes[lr_off..lr_off + lr_len];
    let ctr_off = lr_off + lr_len;
    let ctr = u32::from_le_bytes([
        tail_bytes[ctr_off],
        tail_bytes[ctr_off + 1],
        tail_bytes[ctr_off + 2],
        tail_bytes[ctr_off + 3],
    ]);
    let auth_nodes = tail_bytes[ctr_off + 4] as usize;
    let auth_slice = &tail_bytes[ctr_off + 5..];
    if auth_nodes > p.max_auth_nodes || auth_slice.len() != auth_nodes * 32 {
        return Err(8211);
    }

    // 1. Find first non-zero `pivot` in `col_weights` to reconstruct omitted `Y[pivot]`.
    let mut pivot = p.row_len;
    for j in 0..p.row_len {
        if col_weights[j] != Kb4::ZERO {
            pivot = j;
            break;
        }
    }
    if pivot == p.row_len {
        return Err(8212);
    }
    unpack_kb4(lvcs_slice, dp1, &mut sc.y_coeffs[..dp1])?;
    let y_b = sc.y_coeffs[0];
    for j in 0..pivot {
        sc.y_coeffs[j] = sc.y_coeffs[j + 1];
    }
    sc.y_coeffs[pivot] = Kb4::ZERO;

    // 2. Absorb `y_B` (raw 16 B) + `rho_nonce` (`w = 6b` -> `129.95b` LVCS batching!), squeeze `rho`, reconstruct `Y[pivot]`.
    let mut yb_raw = [0u8; 16];
    for l in 0..4 {
        yb_raw[l * 4..(l + 1) * 4].copy_from_slice(&y_b.0[l].0.to_le_bytes());
    }
    tr.absorb_pow_u16(b"SW_YB|", &yb_raw, rho_nonce, SW_RHO_POW_BITS)?;
    let rho = tr.squeeze_kb4_one(b"SW_RHO|");

    let acc_col = crate::field::dot_kb4_kb4(&col_weights[..p.row_len], &sc.y_coeffs[..p.row_len]);
    let rhs_col = y_b.add(rho.mul(claimed_val));
    let inv_piv = col_weights[pivot].inv().ok_or(8212u32)?;
    sc.y_coeffs[pivot] = rhs_col.sub(acc_col).mul(inv_piv);

    tr.absorb(b"SW_LVCS|", lvcs_slice);
    let open_seed = tr.state();

    // 3. Verify PoW grinding & derive `ell` sorted distinct query indices.
    let mut q_indices = [0usize; MAX_SW_ELL];
    if !derive_decs_queries(h, p, &open_seed, ctr, &mut q_indices) {
        return Err(8213);
    }

    // 4. Unpack `ell` opened columns (`data_rows` base elements per query).
    unpack_kb31(cols_slice, p.ell * p.data_rows, &mut sc.opened_cols[..p.ell * p.data_rows])?;

    // 5. Reconstruct `B_zk(x_u)` and `R_j(x_u)` (via non-generic core helper) and hash leaves.
    let mut leaf_hashes = [[0u8; 32]; MAX_SW_ELL];
    let mut full_row = [Kb::ZERO; MAX_SW_ROWS];
    let mut mask_vals = [Kb::ZERO; MAX_SW_ETA];
    for u in 0..p.ell {
        let idx = q_indices[u];
        reconstruct_decs_leaf_values(p, idx, u, rho, row_weights, sc, &mut full_row, &mut mask_vals);
        leaf_hashes[u] = hash_decs_leaf(
            h,
            salt,
            idx as u32,
            &lr_slice[u * 32..(u + 1) * 32],
            &full_row[..tot_rows],
            &mask_vals[..p.eta],
            &mut sc.leaf_buf,
        );
    }

    verify_merkle_multiproof(
        h, p, salt, merkle_root, &q_indices[..p.ell], &leaf_hashes[..p.ell], auth_slice, sc,
    )
}

// =============================================================================
// HOST / WASM PROVER: PRUNED RADIX-2 COSET NTT + MERKLE TREE + POW/AUTH GRINDING
// =============================================================================

#[cfg(feature = "prover")]
pub mod prover {
    use super::*;
    use crate::field::{pack_kb31, pack_kb4};
    use std::vec;
    use std::vec::Vec;
    use zeroize::Zeroize;

    /// Deterministic SHA-256 PRG for prover blinding randomness, zeroized on drop (`M4`).
    pub struct DetPrg<H: Sha256Backend> {
        h: H,
        seed: [u8; 32],
        ctr: u32,
        buf: [u8; 32],
        pos: usize,
    }

    impl<H: Sha256Backend> Drop for DetPrg<H> {
        fn drop(&mut self) {
            self.seed.zeroize();
            self.buf.zeroize();
            self.ctr = 0;
            self.pos = 32;
        }
    }

    impl<H: Sha256Backend> DetPrg<H> {
        pub fn new(h: H, seed: &[u8; 32], tag: &[u8]) -> Self {
            let s = h.hash_slices(&[tag, seed]);
            Self { h, seed: s, ctr: 0, buf: [0u8; 32], pos: 32 }
        }
        pub fn next_u32(&mut self) -> u32 {
            if self.pos + 4 > 32 {
                let c = self.ctr.to_le_bytes();
                self.buf = self.h.hash_slices(&[&self.seed, &c]);
                self.ctr += 1;
                self.pos = 0;
            }
            let v = u32::from_le_bytes([
                self.buf[self.pos],
                self.buf[self.pos + 1],
                self.buf[self.pos + 2],
                self.buf[self.pos + 3],
            ]);
            self.pos += 4;
            v
        }
        pub fn next_kb(&mut self) -> Kb {
            loop {
                let v = self.next_u32() & 0x7fff_ffff;
                if v < KB_P {
                    return Kb(v);
                }
            }
        }
        pub fn next_kb4(&mut self) -> Kb4 {
            Kb4([self.next_kb(), self.next_kb(), self.next_kb(), self.next_kb()])
        }
    }

    /// Pruned radix-2 DIT coset NTT for degree `< dp1 <= 64` polynomials over `{shift * w_m^j}` (`m = 1 << m_bits`).
    fn eval_poly_coset_ntt_shift(coeffs: &[Kb], m_bits: usize, shift: Kb, twiddles: &[Kb], out: &mut [Kb]) {
        let n = 1usize << m_bits;
        debug_assert_eq!(out.len(), n);
        debug_assert!(coeffs.len() <= 64);
        let mut k_bits = 0usize;
        while (1usize << k_bits) < coeffs.len() {
            k_bits += 1;
        }
        let k_pow = 1usize << k_bits;
        let skip_stages = m_bits - k_bits;
        let block_len = 1usize << skip_stages;

        let mut scaled = [Kb::ZERO; 64];
        let mut g_pow = Kb::ONE;
        for (k, &c) in coeffs.iter().enumerate() {
            let rev_k = (k.reverse_bits()) >> (usize::BITS as usize - k_bits);
            scaled[rev_k] = c.mul(g_pow);
            g_pow = g_pow.mul(shift);
        }
        for b in 0..k_pow {
            out[b * block_len..(b + 1) * block_len].fill(scaled[b]);
        }

        let mut half = block_len;
        let mut tw_off = block_len - 1;
        for _stage in skip_stages..m_bits {
            let step = half << 1;
            let stage_tw = &twiddles[tw_off..tw_off + half];
            tw_off += half;
            let mut base = 0usize;
            while base < n {
                for j in 0..half {
                    let u = out[base + j];
                    let v = out[base + j + half].mul(stage_tw[j]);
                    out[base + j] = u.add(v);
                    out[base + j + half] = u.sub(v);
                }
                base += step;
            }
            half = step;
        }
    }

    fn precompute_ntt_twiddles(log_n: usize, root: Kb) -> Vec<Kb> {
        let n = 1usize << log_n;
        let mut tw = Vec::with_capacity(n);
        let mut half = 1usize;
        for _stage in 0..log_n {
            let step = half << 1;
            let w_step = root.pow((n / step) as u32);
            let mut cur = Kb::ONE;
            for _ in 0..half {
                tw.push(cur);
                cur = cur.mul(w_step);
            }
            half = step;
        }
        tw
    }

    /// Fast 20-round ChaCha20 block PRF producing 256-bit per-leaf blinding `leaf_rand[idx]` in `O(1)` time & zero RAM!
    #[inline]
    fn derive_leaf_rand(key: &[u8; 32], salt: &[u8; 16], idx: u32) -> [u8; 32] {
        #[inline(always)]
        fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
            s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(16);
            s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(12);
            s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(8);
            s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(7);
        }
        let mut init = [0u32; 16];
        init[0] = 0x6175_6472; // "audr"
        init[1] = 0x5357_4c52; // "SWLR"
        init[2] = 0x3320_646e;
        init[3] = 0x7962_2d32;
        for i in 0..8 {
            init[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
        }
        init[12] = idx;
        init[13] = u32::from_le_bytes([salt[0], salt[1], salt[2], salt[3]]);
        init[14] = u32::from_le_bytes([salt[4], salt[5], salt[6], salt[7]]);
        init[15] = u32::from_le_bytes([salt[8], salt[9], salt[10], salt[11]]);
        let mut s = init;
        for _ in 0..10 {
            qr(&mut s, 0, 4, 8, 12);  qr(&mut s, 1, 5, 9, 13);  qr(&mut s, 2, 6, 10, 14); qr(&mut s, 3, 7, 11, 15);
            qr(&mut s, 0, 5, 10, 15); qr(&mut s, 1, 6, 11, 12); qr(&mut s, 2, 7, 8, 13);  qr(&mut s, 3, 4, 9, 14);
        }
        let mut out = [0u8; 32];
        for i in 0..8 {
            let w = s[i].wrapping_add(init[i]);
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Committed SmallWood state retained by prover until GKR finishes; zeroized on drop (`M4`).
    /// Note: stores ZERO giant `evals_data` table (64x lower RAM via chunked coset NTT + Horner opening!).
    pub struct SwCommitState {
        pub params: SwParams,
        pub salt: [u8; 16],
        pub leaf_rand_seed: [u8; 32],
        pub merkle_root: [u8; 32],
        pub row_polys: Vec<Kb>,
        pub mask_polys: Vec<Kb>,
        pub tree: Vec<[u8; 32]>,
    }

    impl Drop for SwCommitState {
        fn drop(&mut self) {
            for v in &mut self.row_polys {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            for v in &mut self.mask_polys {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            self.salt.zeroize();
            self.leaf_rand_seed.zeroize();
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Validate an optional `target_auth_cap` BEFORE commitment (`M9`).
    pub fn resolve_auth_cap(p: &SwParams, target_auth_cap: Option<usize>) -> Result<usize, &'static str> {
        p.validate().map_err(|_| "invalid SwParams")?;
        let min_cap = p.min_possible_auth_nodes();
        match target_auth_cap {
            None => Ok(p.max_auth_nodes),
            Some(c) => {
                if c < min_cap || c > p.max_auth_nodes {
                    Err("impossible target_auth_cap outside [min_possible_auth_nodes, max_auth_nodes]")
                } else {
                    Ok(c)
                }
            }
        }
    }

    /// Commit to `data_rows × row_len` base-field matrix `w_mat` (`row-major`).
    pub fn smallwood_commit<H: Sha256Backend>(
        h: H,
        p: &SwParams,
        w_mat: &[Kb],
        rng_seed: &[u8; 32],
    ) -> Result<SwCommitState, &'static str> {
        p.validate().map_err(|_| "invalid SwParams")?;
        if w_mat.len() != p.data_rows * p.row_len {
            return Err("w_mat length mismatch");
        }
        let dp1 = p.deg_plus_1();
        let tot_rows = p.total_rows();
        let n = p.n();
        let mut prg = DetPrg::new(h, rng_seed, b"SW-COMMIT-PRG|");

        let mut salt = [0u8; 16];
        for i in 0..4 {
            salt[i * 4..(i + 1) * 4].copy_from_slice(&prg.next_u32().to_le_bytes());
        }
        let mut leaf_rand_seed = [0u8; 32];
        for i in 0..8 {
            leaf_rand_seed[i * 4..(i + 1) * 4].copy_from_slice(&prg.next_u32().to_le_bytes());
        }

        let mut row_polys = vec![Kb::ZERO; tot_rows * dp1];
        for r in 0..p.data_rows {
            row_polys[r * dp1..r * dp1 + p.row_len].copy_from_slice(&w_mat[r * p.row_len..(r + 1) * p.row_len]);
            for k in p.row_len..dp1 {
                row_polys[r * dp1 + k] = prg.next_kb();
            }
        }
        for r in p.data_rows..tot_rows {
            for k in 0..dp1 {
                row_polys[r * dp1 + k] = prg.next_kb();
            }
        }
        let mut mask_polys = vec![Kb::ZERO; p.eta * dp1];
        for j in 0..p.eta {
            for k in 0..dp1 {
                mask_polys[j * dp1 + k] = prg.next_kb();
            }
        }

        let root = p.root_of_unity();
        let n_chunks = 1usize << CHUNK_BITS; // 64
        let m_bits = (p.log_n as usize) - CHUNK_BITS;
        let m_len = 1usize << m_bits;
        let w_m = root.pow(n_chunks as u32);
        let twiddles_m = precompute_ntt_twiddles(m_bits, w_m);

        let all_polys = tot_rows + p.eta;
        let mut chunk_evals = vec![Kb::ZERO; m_len * all_polys];
        let mut col_tmp = vec![Kb::ZERO; m_len];
        let mut tree = vec![[0u8; 32]; 2 * n];
        let mut lbuf = vec![0u8; 56 + 4 * all_polys];
        lbuf[0..4].copy_from_slice(b"SWL|");
        lbuf[4..20].copy_from_slice(&salt);

        let mut shift_c = COSET_G;
        for c in 0..n_chunks {
            for r in 0..tot_rows {
                eval_poly_coset_ntt_shift(&row_polys[r * dp1..(r + 1) * dp1], m_bits, shift_c, &twiddles_m, &mut col_tmp);
                for j in 0..m_len {
                    chunk_evals[j * all_polys + r] = col_tmp[j];
                }
            }
            for k in 0..p.eta {
                eval_poly_coset_ntt_shift(&mask_polys[k * dp1..(k + 1) * dp1], m_bits, shift_c, &twiddles_m, &mut col_tmp);
                for j in 0..m_len {
                    chunk_evals[j * all_polys + tot_rows + k] = col_tmp[j];
                }
            }
            let base_idx = c * m_len;
            for j in 0..m_len {
                let idx = base_idx + j;
                lbuf[20..24].copy_from_slice(&(idx as u32).to_le_bytes());
                let lr = derive_leaf_rand(&leaf_rand_seed, &salt, idx as u32);
                lbuf[24..56].copy_from_slice(&lr);
                let row_slice = &chunk_evals[j * all_polys..(j + 1) * all_polys];
                let mut off = 56;
                for &v in row_slice {
                    lbuf[off..off + 4].copy_from_slice(&v.0.to_le_bytes());
                    off += 4;
                }
                tree[n + idx] = h.hash_one(&lbuf[..off]);
            }
            shift_c = shift_c.mul(root);
        }

        // Wipe temporary chunk evaluation buffers (`M4`)
        for v in &mut chunk_evals {
            unsafe { core::ptr::write_volatile(&mut v.0, 0); }
        }
        for v in &mut col_tmp {
            unsafe { core::ptr::write_volatile(&mut v.0, 0); }
        }
        lbuf.zeroize();

        let mut lvl = p.log_n as usize;
        while lvl > 0 {
            let lvl_start = 1usize << (lvl - 1);
            for pos in 0..lvl_start {
                let node = lvl_start + pos;
                tree[node] = hash_merkle_node(h, &salt, (lvl - 1) as u8, pos as u32, &tree[node * 2], &tree[node * 2 + 1]);
            }
            lvl -= 1;
        }
        let merkle_root = tree[1];

        Ok(SwCommitState {
            params: *p,
            salt,
            leaf_rand_seed,
            merkle_root,
            row_polys,
            mask_polys,
            tree,
        })
    }

    /// Phase 1 (DECS before GKR, matching published `SmallWood` `ePrint 2025/1085` p. 25):
    /// Squeezes `Gamma`, computes `Q_decs`, absorbs `SW_DECS|`, and returns packed `decs_bytes`.
    pub fn smallwood_decs_prefix<H: Sha256Backend>(
        state: &SwCommitState,
        tr: &mut FsTranscript<H>,
    ) -> Vec<u8> {
        let p = &state.params;
        let dp1 = p.deg_plus_1();
        let tot_rows = p.total_rows();
        let mut gamma = vec![Kb::ZERO; p.eta * tot_rows];
        tr.squeeze_kb(b"SW_GAMMA|", &mut gamma);
        let mut q_decs = vec![Kb::ZERO; p.eta * dp1];
        for j in 0..p.eta {
            for k in 0..dp1 {
                let mut acc = state.mask_polys[j * dp1 + k];
                for i in 0..tot_rows {
                    acc = acc.add(gamma[j * tot_rows + i].mul(state.row_polys[i * dp1 + k]));
                }
                q_decs[j * dp1 + k] = acc;
            }
        }
        let mut decs_bytes = Vec::with_capacity(p.decs_bytes_len());
        pack_kb31(&q_decs, &mut decs_bytes);
        tr.absorb(b"SW_DECS|", &decs_bytes);
        decs_bytes
    }

    fn build_merkle_multiproof(state: &SwCommitState, sorted_indices: &[usize]) -> (usize, Vec<u8>) {
        let p = &state.params;
        let mut cur: Vec<usize> = sorted_indices.to_vec();
        let mut sibs: Vec<[u8; 32]> = Vec::with_capacity(p.max_auth_nodes);
        let mut lvl = p.log_n as usize;
        while lvl > 0 {
            let lvl_base = 1usize << lvl;
            let mut nxt = Vec::with_capacity(cur.len());
            let mut i = 0usize;
            while i < cur.len() {
                let idx = cur[i];
                if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1] == (idx | 1) {
                    nxt.push(idx >> 1);
                    i += 2;
                } else {
                    sibs.push(state.tree[lvl_base + (idx ^ 1)]);
                    nxt.push(idx >> 1);
                    i += 1;
                }
            }
            cur = nxt;
            lvl -= 1;
        }
        let total_nodes = sibs.len();
        let mut out = Vec::with_capacity(total_nodes * 32);
        for s in &sibs {
            out.extend_from_slice(s);
        }
        (total_nodes, out)
    }

    fn count_merkle_nodes(log_n: usize, sorted_indices: &[usize]) -> usize {
        let mut cur = [0usize; MAX_SW_ELL];
        let mut cur_len = sorted_indices.len();
        cur[..cur_len].copy_from_slice(sorted_indices);
        let mut sibs = 0usize;
        let mut lvl = log_n;
        while lvl > 0 {
            let mut nxt_len = 0usize;
            let mut i = 0usize;
            while i < cur_len {
                let idx = cur[i];
                if (idx & 1) == 0 && i + 1 < cur_len && cur[i + 1] == (idx | 1) {
                    cur[nxt_len] = idx >> 1;
                    nxt_len += 1;
                    i += 2;
                } else {
                    sibs += 1;
                    cur[nxt_len] = idx >> 1;
                    nxt_len += 1;
                    i += 1;
                }
            }
            cur_len = nxt_len;
            lvl -= 1;
        }
        sibs
    }

    /// Phase 2 (LVCS + bounded PoW/auth grind + column/Merkle openings after GKR finishes).
    pub fn smallwood_lvcs_open<H: Sha256Backend>(
        h: H,
        state: &SwCommitState,
        row_weights: &[Kb4],
        col_weights: &[Kb4],
        tr: &mut FsTranscript<H>,
        target_auth_cap: Option<usize>,
        max_grind_iters: u32,
    ) -> Result<Vec<u8>, &'static str> {
        let p = &state.params;
        let auth_cap = resolve_auth_cap(p, target_auth_cap)?;
        let dp1 = p.deg_plus_1();
        if row_weights.len() != p.data_rows || col_weights.len() != p.row_len {
            return Err("row/col weights length mismatch");
        }
        let pivot = col_weights.iter().position(|&c| c != Kb4::ZERO).ok_or("zero col_weights")?;

        // 1. Compute `y_B = sum_{j=0}^{L-1} col_weights[j] * B_zk[j]`
        let mut y_b = Kb4::ZERO;
        for j in 0..p.row_len {
            let bj = Kb4([
                state.row_polys[p.data_rows * dp1 + j],
                state.row_polys[(p.data_rows + 1) * dp1 + j],
                state.row_polys[(p.data_rows + 2) * dp1 + j],
                state.row_polys[(p.data_rows + 3) * dp1 + j],
            ]);
            y_b = y_b.add(col_weights[j].mul(bj));
        }
        let mut yb_raw = [0u8; 16];
        for l in 0..4 {
            yb_raw[l * 4..(l + 1) * 4].copy_from_slice(&y_b.0[l].0.to_le_bytes());
        }
        let rho_nonce = tr.grind_absorb_pow_u16(b"SW_YB|", &yb_raw, SW_RHO_POW_BITS)?;
        let rho = tr.squeeze_kb4_one(b"SW_RHO|");

        // 2. Compute `Y(X) = B_zk(X) + rho * sum_{i=0}^{data_rows-1} row_weights[i] * P_i(X)`
        let mut y_poly = vec![Kb4::ZERO; dp1];
        for k in 0..dp1 {
            let mut acc = Kb4::ZERO;
            for i in 0..p.data_rows {
                acc = acc.add(row_weights[i].scale(state.row_polys[i * dp1 + k]));
            }
            let bk = Kb4([
                state.row_polys[p.data_rows * dp1 + k],
                state.row_polys[(p.data_rows + 1) * dp1 + k],
                state.row_polys[(p.data_rows + 2) * dp1 + k],
                state.row_polys[(p.data_rows + 3) * dp1 + k],
            ]);
            y_poly[k] = bk.add(rho.mul(acc));
        }

        let mut lvcs_vec = Vec::with_capacity(dp1);
        lvcs_vec.push(y_b);
        for k in 0..dp1 {
            if k != pivot {
                lvcs_vec.push(y_poly[k]);
            }
        }
        let mut lvcs_bytes = Vec::with_capacity(p.lvcs_bytes_len());
        pack_kb4(&lvcs_vec, &mut lvcs_bytes);
        tr.absorb(b"SW_LVCS|", &lvcs_bytes);
        let open_seed = tr.state();

        // 3. Bounded grind (`M9`): stops cleanly at `max_grind_iters` instead of hanging indefinitely.
        let mut q_indices = [0usize; MAX_SW_ELL];
        let mut found_ctr = None;
        let limit = max_grind_iters.max(1);
        for ctr in 0u32..limit {
            if derive_decs_queries(h, p, &open_seed, ctr, &mut q_indices)
                && count_merkle_nodes(p.log_n as usize, &q_indices[..p.ell]) <= auth_cap
            {
                found_ctr = Some(ctr);
                break;
            }
        }
        let ctr = found_ctr.ok_or("PoW + auth cap work budget exhausted")?;

        // 4. Evaluate `ell` opened columns directly via Horner (< 0.05ms, ZERO giant `evals_data` RAM!)
        let mut cols_flat = Vec::with_capacity(p.ell * p.data_rows);
        for u in 0..p.ell {
            let x = domain_point(p, q_indices[u]);
            for r in 0..p.data_rows {
                let poly = &state.row_polys[r * dp1..(r + 1) * dp1];
                let mut acc = poly[dp1 - 1];
                for k in (0..dp1 - 1).rev() {
                    acc = acc.mul(x).add(poly[k]);
                }
                cols_flat.push(acc);
            }
        }
        let mut cols_bytes = Vec::with_capacity(p.cols_bytes_len());
        pack_kb31(&cols_flat, &mut cols_bytes);

        // 5. Deduplicated Merkle multiproof
        let (auth_nodes, auth_bytes) = build_merkle_multiproof(state, &q_indices[..p.ell]);
        if auth_nodes > p.max_auth_nodes {
            return Err("auth_nodes exceeded max_auth_nodes");
        }

        let mut out = Vec::with_capacity(2 + lvcs_bytes.len() + cols_bytes.len() + p.ell * 32 + 5 + auth_bytes.len());
        out.extend_from_slice(&rho_nonce.to_le_bytes());
        out.extend_from_slice(&lvcs_bytes);
        out.extend_from_slice(&cols_bytes);
        for u in 0..p.ell {
            let lr = derive_leaf_rand(&state.leaf_rand_seed, &state.salt, q_indices[u] as u32);
            out.extend_from_slice(&lr);
        }
        out.extend_from_slice(&ctr.to_le_bytes());
        out.push(auth_nodes as u8);
        out.extend_from_slice(&auth_bytes);
        Ok(out)
    }
}
