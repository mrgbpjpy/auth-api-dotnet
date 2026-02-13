
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using AuthApi.Data;
using AuthApi.Models;
//using AuthApi.Dtos.Auth;
using AuthApi.Services;
using Microsoft.AspNetCore.Identity.Data;


[ApiController]
[Route("api/auth")]
public class AuthController: ControllerBase
{
    private readonly AppDbContext _context;
    private readonly PasswordHasher<User> _passwordHasher;
    private readonly JwtTokenService _jwtService;   
    
    public AuthController(AppDbContext context, JwtTokenService jwtService)
    {
        _context = context;
        _jwtService = jwtService;
        _passwordHasher = new PasswordHasher<User>();
    }
    // -----------------------------
    // Register
    // -----------------------------

    [HttpPost("register")]
    public async Task<IActionResult> Register(RegisterRequest request)
    {
        var exists = await _context.Users.AnyAsync(u => u.Email == request.Email);

        if (exists)
            return BadRequest("User already exists");

        var user = new User
        {
            Email = request.Email,
            CreatedAt = DateTime.UtcNow
        };

        user.PasswordHash = _passwordHasher.HashPassword(user, request.Password);

        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        return Ok(new { message = "User registered successfully" });

    }

    // -----------------------------
    // LOGIN
    // -----------------------------
    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginRequest request)
    {
        var user = await _context.Users
            .FirstOrDefaultAsync(u => u.Email == request.Email);

        if (user == null)
            return Unauthorized("Invalid credentials");

        var passwordHasher = new PasswordHasher<User>();

        var result = passwordHasher.VerifyHashedPassword(
            user,
            user.PasswordHash,
            request.Password
        );

        if (result == PasswordVerificationResult.Failed)
            return Unauthorized("Invalid credentials");

        // 🔐 Generate JWT
        string token = _jwtService.GenerateToken(user);

        // ✅ RETURN THE TOKEN
        return Ok(new { token });
    }

}
