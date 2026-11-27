
const USERS_KEY = "fubu_users";

// Password strength checker
function strongPassword(password) {
    return password.length >= 12 &&
           /[A-Z]/.test(password) &&
           /[a-z]/.test(password) &&
           /[0-9]/.test(password) &&
           /[^A-Za-z0-9]/.test(password);
}

// Convert data into hexadecimal
function toHex(buffer) {
    return Array.from(new Uint8Array(buffer))
        .map(b => b.toString(16).padStart(2, "0"))
        .join("");
}

// Create a secure password hash
async function hashPassword(password, salt) {
    const encoder = new TextEncoder();

    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );

    const result = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 310000,
            hash: "SHA-256"
        },
        key,
        256
    );

    return toHex(result);
}

// Read registered users
function getUsers() {
    return JSON.parse(localStorage.getItem(USERS_KEY) || "[]");
}

// SIGN UP
const signupForm = document.getElementById("signupForm");

if (signupForm) {
    signupForm.addEventListener("submit", async function(event) {
        event.preventDefault();

        const name = document.getElementById("fullname").value.trim();
        const email = document.getElementById("signupEmail").value.trim().toLowerCase();
        const password = document.getElementById("signupPassword").value;
        const confirm = document.getElementById("confirmPassword").value;
        const message = document.getElementById("message");

        if (!strongPassword(password)) {
            message.textContent = "Please create a stronger password.";
            return;
        }

        if (password !== confirm) {
            message.textContent = "Passwords do not match!";
            return;
        }

        const users = getUsers();

        if (users.some(user => user.email === email)) {
            message.textContent = "This email is already registered.";
            return;
        }

        try {
            const salt = crypto.getRandomValues(new Uint8Array(16));
            const passwordHash = await hashPassword(password, salt);

            users.push({
                name: name,
                email: email,
                salt: toHex(salt),
                passwordHash: passwordHash
            });

            localStorage.setItem(USERS_KEY, JSON.stringify(users));

            alert("Account created successfully! Please sign in.");

            window.location.href = "signin.html";

        } catch (error) {
            message.textContent = "Registration failed. Please try again.";
        }
    });
}

// SIGN IN
const signinForm = document.getElementById("signinForm");

if (signinForm) {
    signinForm.addEventListener("submit", async function(event) {
        event.preventDefault();

        const email = document.getElementById("signinEmail").value.trim().toLowerCase();
        const password = document.getElementById("signinPassword").value;
        const message = document.getElementById("message");

        const users = getUsers();

        const user = users.find(user => user.email === email);

        if (!user) {
            message.textContent = "Account not found. Please sign up first.";
            return;
        }

        try {
            const salt = Uint8Array.from(
                user.salt.match(/.{2}/g),
                byte => parseInt(byte, 16)
            );

            const enteredHash = await hashPassword(password, salt);

            if (enteredHash === user.passwordHash) {
                sessionStorage.setItem("fubu_logged_in", "true");
                sessionStorage.setItem("fubu_user", user.name);

                alert("Login successful!");

                window.location.href = "index.html";

            } else {
                message.textContent = "Incorrect password. Try again.";
            }

        } catch (error) {
            message.textContent = "Login failed. Please try again.";
        }
    });
}

// Protect the homepage
if (document.body.dataset.protected === "true") {
    if (sessionStorage.getItem("fubu_logged_in") !== "true") {
        window.location.replace("signin.html");
    }
}

// LOG OUT
function logout() {
    sessionStorage.removeItem("fubu_logged_in");
    sessionStorage.removeItem("fubu_user");

    window.location.href = "signin.html";
}
