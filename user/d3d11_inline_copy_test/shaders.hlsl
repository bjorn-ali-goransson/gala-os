// The smallest draw that leaves a render pass open: a triangle that
// covers the viewport, built from SV_VertexID so that no vertex buffer
// and no input layout are needed, and a constant colour whose channels
// are exact multiples of 1/255 so that the readback can be compared
// byte for byte.
//
// Compiled with fxc from the pinned Windows SDK (10.0.26100.0) into
// shaders.h; see build.sh.

float4 vs_main(uint id : SV_VertexID) : SV_Position
{
    float2 p = float2(id == 1 ? 3.0 : -1.0, id == 2 ? -3.0 : 1.0);
    return float4(p, 0.0, 1.0);
}

float4 ps_main() : SV_Target
{
    return float4(64.0 / 255.0, 128.0 / 255.0, 192.0 / 255.0, 1.0);
}
