//! Combining two geometries (ID2D1Geometry::CombineWithGeometry): the
//! boolean of two filled shapes, as closed polygons and the fill rule
//! to read them under. Excel asks for a rectangle with a rounded
//! rectangle excluded from it and stops when it is refused.
//!
//! Both shapes are flattened first, as every fill here is. Then:
//!
//! - **Union** and **xor** need no cutting. A union is both shapes
//!   wound the same way under the winding rule; an xor is both shapes
//!   under the alternate rule, where the overlap cancels. Windows hands
//!   back two figures for an xor of two shapes that cross (measured),
//!   which is the same answer.
//! - **Intersect** and **exclude** are cut where the two boundaries
//!   cross. Each boundary is split at every crossing, each piece is
//!   kept or dropped by whether it runs inside the other shape, and the
//!   kept pieces are chained back into closed figures through the
//!   crossings they share -- the crossing point is one value written
//!   into both boundaries, so the chaining joins on equality and needs
//!   no tolerance of its own.
//! - Where the two do not cross at all (one inside the other, or the
//!   two apart) the same selection applies to whole boundaries, so a
//!   rectangle with a rounded rectangle inside it excluded comes out as
//!   the rectangle with the rounded one reversed inside it: a hole.
//!
//! Limits: a crossing exactly at a vertex of either boundary, and two
//! boundaries that run along each other, are not cut (`cross` keeps to
//! the open interval of both segments); a chain that cannot be closed
//! is refused rather than answered wrongly, and says so in the ledger.

use alloc::vec::Vec;

use crate::geometry::{Path, contains_point};
use crate::{Matrix, Point};

pub const UNION: u32 = 0;
pub const INTERSECT: u32 = 1;
pub const XOR: u32 = 2;
pub const EXCLUDE: u32 = 3;

/// How far from a segment's end a crossing is still its own point.
const EPS: f32 = 1e-6;

/// The answer: closed polygons and the rule a fill reads them under.
pub struct Combined {
    pub polys: Vec<Vec<Point>>,
    pub winding: bool,
}

fn push<T>(v: &mut Vec<T>, x: T) -> bool {
    if v.try_reserve(1).is_err() {
        return false;
    }
    v.push(x);
    true
}

/// Twice the signed area: positive when the points wind one way,
/// negative the other.
fn area2(p: &[Point]) -> f32 {
    let mut a = 0.0;
    for i in 0..p.len() {
        let (u, v) = (p[i], p[(i + 1) % p.len()]);
        a += u.x * v.y - v.x * u.y;
    }
    a
}

fn reverse(p: &mut [Point]) {
    p.reverse();
}

/// `p` wound so its signed area has the sign `positive` asks for.
fn orient(mut p: Vec<Point>, positive: bool) -> Vec<Point> {
    if (area2(&p) > 0.0) != positive {
        reverse(&mut p);
    }
    p
}

/// Where two segments cross: how far along each, and the point. Only a
/// crossing strictly inside both segments counts, so a boundary that
/// merely touches another at a vertex is left whole.
fn cross(a0: Point, a1: Point, b0: Point, b1: Point) -> Option<(f32, f32, Point)> {
    let (rx, ry) = (a1.x - a0.x, a1.y - a0.y);
    let (sx, sy) = (b1.x - b0.x, b1.y - b0.y);
    let d = rx * sy - ry * sx;
    if d.abs() < 1e-12 {
        return None;
    }
    let (qx, qy) = (b0.x - a0.x, b0.y - a0.y);
    let t = (qx * sy - qy * sx) / d;
    let u = (qx * ry - qy * rx) / d;
    if !(EPS..=1.0 - EPS).contains(&t) || !(EPS..=1.0 - EPS).contains(&u) {
        return None;
    }
    Some((t, u, Point { x: a0.x + t * rx, y: a0.y + t * ry }))
}

/// A boundary with every crossing written into it, and which of its
/// points are crossings.
struct Split {
    pts: Vec<Point>,
    cut: Vec<bool>,
}

/// Every crossing of `a`'s boundaries with `b`'s, written into both:
/// the point is computed once and copied into each, so the two sides
/// hold the same value.
fn split_all(a: &[Vec<Point>], b: &[Vec<Point>]) -> Option<(Vec<Split>, Vec<Split>)> {
    // Per polygon and edge, the crossings on it: (how far along, point).
    let mut on_a: Vec<Vec<Vec<(f32, Point)>>> = Vec::new();
    let mut on_b: Vec<Vec<Vec<(f32, Point)>>> = Vec::new();
    for poly in a {
        let mut per_edge = Vec::new();
        per_edge.try_reserve(poly.len()).ok()?;
        per_edge.resize_with(poly.len(), Vec::new);
        push(&mut on_a, per_edge).then_some(())?;
    }
    for poly in b {
        let mut per_edge = Vec::new();
        per_edge.try_reserve(poly.len()).ok()?;
        per_edge.resize_with(poly.len(), Vec::new);
        push(&mut on_b, per_edge).then_some(())?;
    }
    for (i, pa) in a.iter().enumerate() {
        for ei in 0..pa.len() {
            let (a0, a1) = (pa[ei], pa[(ei + 1) % pa.len()]);
            for (j, pb) in b.iter().enumerate() {
                for ej in 0..pb.len() {
                    let (b0, b1) = (pb[ej], pb[(ej + 1) % pb.len()]);
                    if let Some((t, u, p)) = cross(a0, a1, b0, b1) {
                        push(&mut on_a[i][ei], (t, p)).then_some(())?;
                        push(&mut on_b[j][ej], (u, p)).then_some(())?;
                    }
                }
            }
        }
    }
    Some((build(a, &mut on_a)?, build(b, &mut on_b)?))
}

/// The boundaries with their crossings in order along each edge.
fn build(polys: &[Vec<Point>], on: &mut [Vec<Vec<(f32, Point)>>]) -> Option<Vec<Split>> {
    let mut out = Vec::new();
    for (i, poly) in polys.iter().enumerate() {
        let mut s = Split { pts: Vec::new(), cut: Vec::new() };
        for ei in 0..poly.len() {
            push(&mut s.pts, poly[ei]).then_some(())?;
            push(&mut s.cut, false).then_some(())?;
            let here = &mut on[i][ei];
            here.sort_by(|x, y| x.0.partial_cmp(&y.0).unwrap_or(core::cmp::Ordering::Equal));
            for (_, p) in here.iter() {
                push(&mut s.pts, *p).then_some(())?;
                push(&mut s.cut, true).then_some(())?;
            }
        }
        push(&mut out, s).then_some(())?;
    }
    Some(out)
}

/// A piece of a boundary between two crossings (or a whole boundary,
/// when nothing crosses it): its points, and whether it is closed.
struct Run {
    pts: Vec<Point>,
    closed: bool,
}

/// `s` cut into runs at its crossings.
fn runs(s: &Split) -> Option<Vec<Run>> {
    let n = s.pts.len();
    let mut out = Vec::new();
    let Some(first) = (0..n).find(|&i| s.cut[i]) else {
        // Nothing crosses it: the whole boundary is one closed run.
        let mut pts = Vec::new();
        pts.try_reserve(n).ok()?;
        pts.extend_from_slice(&s.pts);
        push(&mut out, Run { pts, closed: true }).then_some(())?;
        return Some(out);
    };
    let mut pts = Vec::new();
    push(&mut pts, s.pts[first]).then_some(())?;
    for k in 1..=n {
        let i = (first + k) % n;
        push(&mut pts, s.pts[i]).then_some(())?;
        if s.cut[i] {
            let mut done = Vec::new();
            done.try_reserve(pts.len()).ok()?;
            done.extend_from_slice(&pts);
            push(&mut out, Run { pts: done, closed: false }).then_some(())?;
            pts.clear();
            push(&mut pts, s.pts[i]).then_some(())?;
        }
    }
    Some(out)
}

/// Does `r` run inside `other`? Asked of the middle of its first step,
/// which is on the boundary of its own shape and either in or out of
/// the other, never on it (the crossings are where they would meet).
fn inside(r: &Run, other: &[Vec<Point>], winding: bool) -> bool {
    if r.pts.len() < 2 {
        return false;
    }
    let (a, b) = (r.pts[0], r.pts[1]);
    let mid = Point { x: (a.x + b.x) / 2.0, y: (a.y + b.y) / 2.0 };
    contains_point(other, mid, winding)
}

fn same(a: Point, b: Point) -> bool {
    a.x == b.x && a.y == b.y
}

/// The kept pieces chained back into closed polygons. A piece ends at a
/// crossing, and exactly one other kept piece starts there.
fn chain(mut pieces: Vec<Run>) -> Option<Vec<Vec<Point>>> {
    let mut out = Vec::new();
    for p in pieces.iter_mut().filter(|p| p.closed) {
        let mut pts = Vec::new();
        pts.try_reserve(p.pts.len()).ok()?;
        pts.extend_from_slice(&p.pts);
        push(&mut out, pts).then_some(())?;
    }
    pieces.retain(|p| !p.closed);
    let mut used = Vec::new();
    used.try_reserve(pieces.len()).ok()?;
    used.resize(pieces.len(), false);
    for start in 0..pieces.len() {
        if used[start] {
            continue;
        }
        used[start] = true;
        let mut poly: Vec<Point> = Vec::new();
        poly.try_reserve(pieces[start].pts.len()).ok()?;
        poly.extend_from_slice(&pieces[start].pts);
        loop {
            let end = *poly.last()?;
            if same(end, poly[0]) {
                poly.pop();
                break;
            }
            let next = (0..pieces.len()).find(|&i| !used[i] && same(pieces[i].pts[0], end))?;
            used[next] = true;
            for p in &pieces[next].pts[1..] {
                push(&mut poly, *p).then_some(())?;
            }
        }
        if poly.len() >= 3 {
            push(&mut out, poly).then_some(())?;
        }
    }
    Some(out)
}

/// The two shapes combined. `m` is applied to `b`, as Direct2D applies
/// the transform to the geometry handed in.
pub fn combine(a: &Path, b: &Path, m: &Matrix, mode: u32) -> Option<Combined> {
    let pa = a.fill_polys(&Matrix::IDENTITY)?;
    let pb = b.fill_polys(m)?;
    if mode == UNION || mode == XOR {
        // Both shapes, read under the rule that says it: the winding
        // rule over boundaries wound the same way is their union, and
        // the alternate rule over both is what is in one and not both.
        let mut polys = Vec::new();
        for p in pa.into_iter().chain(pb) {
            let p = if mode == UNION { orient(p, true) } else { p };
            push(&mut polys, p).then_some(())?;
        }
        return Some(Combined { polys, winding: mode == UNION });
    }
    let (sa, sb) = split_all(&pa, &pb)?;
    let mut kept: Vec<Run> = Vec::new();
    for s in &sa {
        for r in runs(s)? {
            let within = inside(&r, &pb, b.winding);
            if within == (mode == INTERSECT) {
                push(&mut kept, r).then_some(())?;
            }
        }
    }
    for s in &sb {
        for r in runs(s)? {
            if !inside(&r, &pa, a.winding) {
                continue;
            }
            // A boundary of the other shape that runs inside this one
            // bounds the answer: as it is for an intersection, turned
            // round for an exclusion, where it is the edge of a hole.
            let mut r = r;
            if mode == EXCLUDE {
                reverse(&mut r.pts);
            }
            push(&mut kept, r).then_some(())?;
        }
    }
    let polys = chain(kept)?;
    Some(Combined { polys, winding: true })
}
