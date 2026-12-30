/* The Zapline horizon: a planet limb with drifting energy lines.
   Progressive enhancement over assets/horizon.webp. Runs at a reduced
   resolution and about 30fps, and only while it is on screen. Without
   hardware acceleration, or if frames run slow, the still image stays. */
function mountHorizon(canvas, { animate = true, scale = 0.75, software = false } = {}) {
  const gl = canvas.getContext("webgl", { antialias: false, alpha: false, powerPreference: "low-power", failIfMajorPerformanceCaveat: !software });
  if (!gl) return null;

  const vertex = "attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}";
  const fragment = `
precision highp float;
uniform vec2 res; uniform float t;
float hash(vec2 p){p=fract(p*vec2(123.34,456.21));p+=dot(p,p+45.32);return fract(p.x*p.y);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);
  return mix(mix(hash(i),hash(i+vec2(1,0)),f.x),mix(hash(i+vec2(0,1)),hash(i+vec2(1,1)),f.x),f.y);}
float ridge(vec2 p){return 1.-abs(2.*noise(p)-1.);}
void main(){
  vec2 uv=gl_FragCoord.xy/res;
  vec2 p=vec2((uv.x-.5)*1.9,-.73-(1.-uv.y)*.5);
  float d=length(p),a=atan(p.x,-p.y);
  vec3 c=vec3(0.);
  float inside=smoothstep(1.002,.996,d);
  float warp=(noise(vec2(a*6.+t*.05,d*9.))-.5)*.026+(noise(vec2(a*21.-t*.05,d*26.))-.5)*.006;
  float r=d+warp,s=0.;
  s+=pow(ridge(vec2(a*4.+t*.05,r*84.)),6.)*.5;
  s+=pow(ridge(vec2(a*6.-t*.04,r*150.+7.)),5.)*.5;
  s+=pow(ridge(vec2(a*10.+t*.04,r*250.+19.)),4.)*.38;
  float limb=smoothstep(.70,1.,d);
  c+=inside*s*limb*mix(vec3(.42,.12,.70),vec3(.60,.24,.98),limb)*.9;
  c+=inside*pow(limb,3.)*vec3(.25,.02,.52)*.8;
  float e=abs(d-1.),near=exp(-a*a*3.2);
  c+=vec3(.50,.06,1.)*exp(-e*(d>1.?30.:46.))*(.22+.95*near);
  c+=vec3(1.,.86,1.)*exp(-e*190.)*exp(-a*a*6.)*1.7;
  c+=step(1.,d)*vec3(.34,.02,.70)*exp(-(d-1.)*10.)*.34*near;
  c*=smoothstep(0.,.10,uv.x)*smoothstep(1.,.90,uv.x)*smoothstep(0.,.22,uv.y);
  float m=max(c.r,max(c.g,c.b));
  if(m>1.)c=mix(c/m,vec3(1.,.93,1.),min(.98,(m-1.)*.95));
  c+=(hash(gl_FragCoord.xy)-.5)/255.;
  gl_FragColor=vec4(c,1.);
}`;
  const program = gl.createProgram();
  for (const [type, source] of [[gl.VERTEX_SHADER, vertex], [gl.FRAGMENT_SHADER, fragment]]) {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    gl.attachShader(program, shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return null;
  gl.useProgram(program);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(0);
  gl.bindAttribLocation(program, 0, "p");
  gl.vertexAttribPointer(gl.getAttribLocation(program, "p"), 2, gl.FLOAT, false, 0, 0);
  const uRes = gl.getUniformLocation(program, "res");
  const uTime = gl.getUniformLocation(program, "t");

  let frame = 0, last = 0, visible = true, slow = 0;
  const draw = (now) => {
    gl.uniform2f(uRes, canvas.width, canvas.height);
    gl.uniform1f(uTime, 40 + now / 1000);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  };
  const resize = () => {
    const ratio = Math.min(devicePixelRatio || 1, 1.5) * scale;
    canvas.width = Math.round(canvas.clientWidth * ratio);
    canvas.height = Math.round(canvas.clientHeight * ratio);
    gl.viewport(0, 0, canvas.width, canvas.height);
    draw(last);
  };
  const loop = (now) => {
    frame = requestAnimationFrame(loop);
    if (now - last < 32) return;
    if (last && now - last < 1000) slow = now - last > 70 ? slow + 1 : Math.max(0, slow - 1);
    if (slow > 12) { animate = false; cancelAnimationFrame(frame); return; }
    last = now;
    draw(now);
  };
  const sync = () => {
    cancelAnimationFrame(frame);
    if (animate && visible && !document.hidden) frame = requestAnimationFrame(loop);
  };
  new ResizeObserver(resize).observe(canvas);
  new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; sync(); }).observe(canvas);
  document.addEventListener("visibilitychange", sync);
  canvas.addEventListener("webglcontextlost", () => { cancelAnimationFrame(frame); canvas.hidden = true; });
  resize();
  return canvas;
}
