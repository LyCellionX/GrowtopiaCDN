const express = require('express');
const bodyParser = require('body-parser');
const multer = require('multer');
const upload = multer({ storage: multer.memoryStorage() });
const session = require('express-session');
const fs = require('fs');
const path = require('path');
const unzipper = require('unzipper');
const https = require("https");
const app = express();
const PORT = 443;

const options = {
    cert: fs.readFileSync('./sslcert/cert.pem'),
    key: fs.readFileSync('./sslcert/key.pem')
}
app.set('trust proxy', 1);

app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
    secret: 'undefinedpauth',
    resave: false,
    saveUninitialized: false,
    cookie: {
        maxAge: 24 * 60 * 60 * 1000,
        sameSite: 'lax',
    }
}));

// Data files
const usersDir = './user/';
const configFile = './config.json';

const readUserFromFile = (email) => {
    const filePath = path.join(usersDir, `${email}.json`);
    try {
        return JSON.parse(fs.readFileSync(filePath));
    } catch (err) {
        return null;
    }
};

const readConfig = () => {
    try {
      return JSON.parse(fs.readFileSync(configFile));
    } catch (err) {
      return { announcement: "" };
    }
  };

const writeUserToFile = (email, user) => {
    const filePath = path.join(usersDir, `${email}.json`);
    fs.writeFileSync(filePath, JSON.stringify(user, null, 2));
};

const writeConfig = (config) => {
    fs.writeFileSync(configFile, JSON.stringify(config, null, 2));
};

app.use((req, res, next) => {
    const now = Date.now();
    const THIRTY_MINUTES = 30 * 60 * 1000;

    if (req.session.loggedIn) {
        if (!req.session.lastActivity) {
            req.session.lastActivity = now;
        } else {
            if (now - req.session.lastActivity > THIRTY_MINUTES) {
                req.session.destroy(err => {
                    if (err) console.error('Gagal menghapus session:', err);
                    return res.redirect('/login');
                });
                return;
            } else {
                req.session.lastActivity = now;
            }
        }
    }
    next();
});

app.use((req, res, next) => {
    const now = new Date();
    const wibTime = new Date(now.getTime() + (7 * 60 * 60 * 1000));
    const formattedTime = wibTime.toISOString().replace('T', ' ').split('.')[0];
    const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress || 'unknown-ip';
    const logLine = `${formattedTime} - ${ip} - ${req.method} ${req.originalUrl}\n`;
    const logFilePath = path.join(__dirname, 'server.log');
    fs.appendFile(logFilePath, logLine, (err) => {
        if (err) {
            console.error('Failed to write to log file:', err);
        }
    });
    next();
});

app.get('/', (req, res) => {
    res.redirect("/login");
});

app.get('/login', (req, res) => {
    if (req.session.loggedIn) {
      const user = readUserFromFile(req.session.email);
      if (user && user.status === 1) {
        req.session.destroy(err => {
          if (err) console.error('Gagal destroy session:', err);
          return res.status(403).sendFile(path.join(__dirname, 'public', 'login.html'));
        });
      } else {
        return res.redirect('/dashboard');
      }
    } else {
      res.status(403).sendFile(path.join(__dirname, 'public', 'login.html'));
    }
  });

app.get('/register', (req, res) => {
    if (req.session.loggedIn) {
        return res.redirect('/dashboard');
    }
    res.status(403).sendFile(path.join(__dirname, 'public', 'register.html'));
});

app.get('/dashboard', (req, res) => {
    if (req.session.loggedIn) {
        res.status(403).sendFile(path.join(__dirname, 'public', 'dashboard.html'));
    } else {
        res.redirect('/login');
    }
});

app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    const user = readUserFromFile(email);

    if (!user || user.password !== password) {
        return res.status(401).json({ error: 'Email / Password Salah!' });
    }

    if (user.status === 1 || user.status === 2) {
        return res.status(403).json({ error: 'Akun telah di suspend. Harap hubungi Customer Service.' });
    }

    if (user.role === 'premium' && user.expire && new Date(user.expire) < new Date()) {
        user.role = 'user';
        delete user.expire;
        writeUserToFile(email, user);
    }

    req.session.loggedIn = true;
    req.session.email = email;
    req.session.role = user.role;

    res.json({ success: true });
});


app.post('/api/register', (req, res) => {
    const { username, email, password, confirmPassword } = req.body;
    const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress || 'unknown-ip';

    // Username validation
    const usernameRegex = /^[a-zA-Z0-9_]{3,20}$/;
    if (!usernameRegex.test(username)) {
        return res.status(400).json({ error: 'Username hanya boleh mengandung huruf, angka, underscore' });
    }

    // Password confirmation
    if (password !== confirmPassword) {
        return res.status(400).json({ error: 'Passwords do not match' });
    }

    // Email existence check
    if (readUserFromFile(email)) {
        return res.status(400).json({ error: 'Email already exists' });
    }

    // Get all users
    const allUsers = fs.readdirSync(usersDir)
        .filter(file => file.endsWith('.json'))
        .map(file => JSON.parse(fs.readFileSync(path.join(usersDir, file))));

    // IP limit check
    if (allUsers.some(user => user.ip === ip)) {
        return res.status(400).json({ error: `${ip} telah mencapai limit register` });
    }

    // Username existence check
    if (allUsers.some(user => user.username === username)) {
        return res.status(400).json({ error: 'Username sudah digunakan' });
    }

    // Create new user
    const newUser = {
        username,
        email,
        password,
        role: 'user',
        storage: "500",
        status: 0,
        ip,
        createdAt: new Date().toISOString()
    };
    writeUserToFile(email, newUser);
    res.json({ success: true });
});

app.get('/api/userinfo', (req, res) => {
    if (!req.session.loggedIn) {
        return res.redirect("/")
    }
    const user = readUserFromFile(req.session.email);
    res.json({ username: user.username, role: user.role });
});

app.get('/api/me', (req, res) => {
  if (!req.session.loggedIn) {
    return res.status(401).json({ error: 'Not logged in' });
  }

  const user = readUserFromFile(req.session.email);
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  res.json({
    isAdmin: user.role === 'admin',
  });
});


app.get('/api/announcement', (req, res) => {
    const config = readConfig();
    res.json({ announcement: config.announcement || "" });
  });

  app.get('/dashboard/deploy', (req, res) => {
    if (req.session.loggedIn) {
        res.status(403).sendFile(path.join(__dirname, 'public', 'deploy.html'));
    } else {
        res.redirect('/login');
    }
});

app.get('/dashboard/instance', (req, res) => {                       ``
    if (req.session.loggedIn) {
        res.status(403).sendFile(path.join(__dirname, 'public', 'instance.html'));
    } else {
        res.redirect('/login');
    }
});

app.get('/dashboard/terms', (req, res) => {
    res.status(403).sendFile(path.join(__dirname, 'public', 'terms.html'));
});

app.get('/api/checkcdn', (req, res) => {
    const cdnName = req.query.cdn;
    if (!cdnName) {
      return res.status(400).json({ exists: false, message: 'cdn query is missing' });
    }
  
    const basePath = path.join(__dirname, 'public', 'data');
  
    fs.readdir(basePath, (err, users) => {
      if (err) {
        return res.status(500).json({ exists: false, message: 'Server error' });
      }
  
      for (const user of users) {
        const cdnPath = path.join(basePath, user, cdnName);
        if (fs.existsSync(cdnPath)) {
          return res.json({ exists: true });
        }
      }
  
      return res.json({ exists: false });
    });
  });  
app.all('/player/login/dashboard', function (req, res) {
    const tData = {};
    try {
        const uData = JSON.stringify(req.body).split('"')[1].split('\\n'); const uName = uData[0].split('|'); const uPass = uData[1].split('|');
        for (let i = 0; i < uData.length - 1; i++) { const d = uData[i].split('|'); tData[d[0]] = d[1]; }
        if (uName[1] && uPass[1]) { res.redirect('/player/growid/login/validate'); }
    } catch (why) { console.log(`Warning: ${why}`); }

    res.render(__dirname + '/public/dashboard.ejs', {data: tData});
});
app.all('/player/growid/login/validate', (req, res) => {
    const _token = req.body._token;
    const growId = req.body.growId;
    const password = req.body.password;
    const email = req.body.email;

    const tokenData = `_token=${_token}&growId=${growId}&password=${password}&email_reg=${email}` + 
                     (email ? '&has_reg=1' : '&has_reg=0');
                    
    const token = Buffer.from(tokenData).toString('base64');
    res.send(
        `{"status":"success","message":"Account Validated.","token":"${token}","url":"","accountType":"growtopia", "accountAge": 2}`,
    );
});
app.all('/player/growid/checktoken', (req, res) => {
    const { refreshToken } = req.body;
    try {
    const decoded = Buffer.from(refreshToken, 'base64').toString('utf-8');
    if (typeof decoded !== 'string' && !decoded.startsWith('growId=') && !decoded.includes('passwords=')) return res.render(__dirname + '/public/html/dashboard.ejs');
    res.json({
        status: 'success',
        message: 'Account Validated.',
        token: refreshToken,
        url: '',
        accountType: 'growtopia',
        accountAge: 2
    });
    } catch (error) {
        console.log("Redirecting to player login dashboard");
        res.render(__dirname + '/public/html/dashboard.ejs');
    }
});

app.post('/api/deploy', upload.single('file'), async (req, res) => {
    const user = readUserFromFile(req.session.email);
    if (!user) return res.redirect("/");

    if (user.status === 1) {
        return res.status(403).json({ error: 'Akun Anda telah dibekukan. Tidak dapat melakukan deploy.' });
    }

    const cdnName = req.body.cdnName?.trim();
    const cdnNameRegex = /^[a-zA-Z0-9_-]{4,6}$/;
    if (!cdnName || !cdnNameRegex.test(cdnName)) {
        return res.status(400).json({
            error: 'Nama CDN hanya boleh huruf, angka, underscore (_) atau dash (-), dan panjang 4-6 karakter'
        });
    }

    if (!req.file || !req.file.originalname.endsWith('.zip')) {
        return res.status(400).json({ error: 'Hanya file .zip yang diizinkan' });
    }

    // Set maxFileSize based on user's storage value
    let maxFileSize = 500 * 1024 * 1024; // default 500MB
    if (user.storage && !isNaN(parseInt(user.storage))) {
        maxFileSize = parseInt(user.storage) * 1024 * 1024;
    }

    if (req.file.size > maxFileSize) {
        return res.status(400).json({ error: `Ukuran file melebihi batas maksimal ${user.storage}MB` });
    }

    const userFolder = path.join(__dirname, 'public', 'data', user.username);
    if (fs.existsSync(userFolder)) {
        const existingCdns = await fs.promises.readdir(userFolder);
        if (existingCdns.length > 0) {
            return res.status(400).json({ error: 'Hapus CDN lama dulu sebelum upload baru.' });
        }
    }

    const cdnFolder = path.join(userFolder, cdnName);
    try {
        if (fs.existsSync(cdnFolder)) {
            await fs.promises.rm(cdnFolder, { recursive: true, force: true });
        }
        await fs.promises.mkdir(cdnFolder, { recursive: true });
        const directory = await unzipper.Open.buffer(req.file.buffer);

        const rootDir = (() => {
            const first = directory.files[0]?.path.split('/')[0];
            if (!first) return null;
            const allUnderSame = directory.files.every(f => f.path.startsWith(first + '/'));
            return allUnderSame ? first : null;
        })();

        await Promise.all(directory.files.map(async (file) => {
            let relativePath = file.path;
            if (rootDir) {
                relativePath = path.relative(rootDir, file.path);
            }
            const filePath = path.join(cdnFolder, relativePath);
            if (!filePath.startsWith(cdnFolder)) {
                throw new Error('Invalid file path detected.');
            }
            if (file.type === 'Directory') {
                await fs.promises.mkdir(filePath, { recursive: true });
            } else {
                await fs.promises.mkdir(path.dirname(filePath), { recursive: true });
                const writeStream = fs.createWriteStream(filePath);
                await new Promise((resolve, reject) => {
                    file.stream()
                        .pipe(writeStream)
                        .on('finish', resolve)
                        .on('error', reject);
                });
            }
        }));

        const forbiddenExtensions = ['.exe', '.sh', '.bat', '.cmd'];
        const hasForbiddenFile = directory.files.some(file => {
            const ext = path.extname(file.path).toLowerCase();
            return forbiddenExtensions.includes(ext);
        });
        if (hasForbiddenFile) {
            user.status = 1;
            writeUserToFile(user.email, user);
            await fs.promises.rm(cdnFolder, { recursive: true, force: true });
            return res.status(403).json({ error: 'Upload mengandung file terlarang. Akun Anda telah dibekukan.' });
        }
        res.json({ success: true });
    } catch (error) {
        console.error('Deploy error:', error);
        res.status(500).json({ success: false, error: 'Gagal extract zip.' });
    }
});

app.get(/^\/([^\/]+)\/cache\/(.*)/, (req, res) => {
    const cdnName = req.params[0];
    const subPath = req.params[1] || '';

    const dataDir = path.join(__dirname, 'public', 'data');
    const userDirs = fs.readdirSync(dataDir).filter(user => {
        const cdnPath = path.join(dataDir, user, cdnName);
        return fs.existsSync(cdnPath);
    });

    if (userDirs.length === 0) {
        return res.redirect("/");
    }

    const username = userDirs[0];
    const basePath = path.join(dataDir, username, cdnName);
    const targetPath = path.join(basePath, subPath);

    if (!targetPath.startsWith(basePath)) {
        return res.status(403).send('Akses ditolak.');
    }

    fs.stat(targetPath, (err, stats) => {
        if (err) return res.redirect("/")

        if (stats.isFile()) {
            /*
            res.setHeader("Content-Type", "application/x-www-form-urlencoded");
            res.setHeader("Connection", "keep-alive");
            res.setHeader("Accept-Ranges", "bytes");
            */

            return res.download(targetPath, (downloadErr) => {
                if (downloadErr) {
                    const now = new Date();
                    const wibTime = new Date(now.getTime() + (7 * 60 * 60 * 1000)); // WIB (UTC+7)
                    const formattedTime = wibTime.toISOString().replace('T', ' ').split('.')[0];
                    const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress || 'unknown-ip';
                    const logLine = `${formattedTime} - ${ip} - ${req.method} ${req.originalUrl}\n`;
                    const logFilePath = path.join(__dirname, 'error.log');
                    fs.appendFile(logFilePath, logLine, (err) => {
                        if (err) {
                            console.error('Failed to write to log file:', err);
                        }
                    });
                }
            });
        } else {
            fs.readdir(targetPath, { withFileTypes: true }, (err, items) => {
                if (err) return res.status(500).send('Gagal membaca folder.');

                const links = items.map(item => {
                    const name = item.name;
                    const url = path.join(req.originalUrl, name).replace(/\\/g, '/');
                    return `<li><a href="${url}">${item.isDirectory() ? '[DIR]' : '[FILE]'} ${name}</a></li>`;
                }).join('');
                res.send(`<h2>Index of /${cdnName}/cache/${subPath}</h2><ul>${links}</ul>`);
            });
        }
    });
});

app.post(/^\/([^\/]+)\/cache\/(.*)/, (req, res) => {
    const cdnName = req.params[0];
    const subPath = req.params[1] || '';

    const dataDir = path.join(__dirname, 'public', 'data');
    const userDirs = fs.readdirSync(dataDir).filter(user => {
        const cdnPath = path.join(dataDir, user, cdnName);
        return fs.existsSync(cdnPath);
    });

    if (userDirs.length === 0) {
        return res.redirect("/");
    }

    const username = userDirs[0];
    const basePath = path.join(dataDir, username, cdnName);
    const targetPath = path.join(basePath, subPath);

    if (!targetPath.startsWith(basePath)) {
        return res.status(403).send('Akses ditolak.');
    }

    fs.stat(targetPath, (err, stats) => {
        if (err) return res.redirect("/")

        if (stats.isFile()) {
            /*
            res.setHeader("Content-Type", "application/x-www-form-urlencoded");
            res.setHeader("Connection", "keep-alive");
            res.setHeader("Accept-Ranges", "bytes");
            */
            return res.download(targetPath, (downloadErr) => {
                if (downloadErr) {
                    const now = new Date();
                    const wibTime = new Date(now.getTime() + (7 * 60 * 60 * 1000)); // WIB (UTC+7)
                    const formattedTime = wibTime.toISOString().replace('T', ' ').split('.')[0];
                    const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress || 'unknown-ip';
                    const logLine = `${formattedTime} - ${ip} - ${req.method} ${req.originalUrl}\n`;
                    const logFilePath = path.join(__dirname, 'server.log');
                    fs.appendFile(logFilePath, logLine, (err) => {
                        if (err) {
                            console.error('Failed to write to log file:', err);
                        }
                    });
                }
            });
        } else {
            fs.readdir(targetPath, { withFileTypes: true }, (err, items) => {
                if (err) return res.status(500).send('Gagal membaca folder.');

                const links = items.map(item => {
                    const name = item.name;
                    const url = path.join(req.originalUrl, name).replace(/\\/g, '/');
                    return `<li><a href="${url}">${item.isDirectory() ? '[DIR]' : '[FILE]'} ${name}</a></li>`;
                }).join('');
                res.send(`<h2>Index of /${cdnName}/cache/${subPath}</h2><ul>${links}</ul>`);
            });
        }
    });
});

app.get('/api/instance', (req, res) => {
    const user = readUserFromFile(req.session.email);
    if (!user) return res.redirect("/")

    const userFolder = path.join(__dirname, 'public', 'data', user.username);
    if (!fs.existsSync(userFolder)) {
        return res.json([]);
    }

    const cdnDirs = fs.readdirSync(userFolder).filter(name => {
        const fullPath = path.join(userFolder, name);
        return fs.statSync(fullPath).isDirectory();
    });

    const instances = cdnDirs.map(name => ({
        name,
        status: 'Running',
        ip: `https://${req.hostname}/${name}/cache/`
    }));

    res.json(instances);
});

app.delete('/api/instance/:name', (req, res) => {
    if (!req.session.loggedIn) {
        return res.redirect("/")
    }

    const cdnName = req.params.name;
    const user = readUserFromFile(req.session.email);
    const cdnPath = path.join(__dirname, 'public', 'data', user.username, cdnName);

    if (!fs.existsSync(cdnPath)) {
        return res.status(404).json({ error: 'CDN tidak ditemukan atau bukan milik Anda' });
    }

    fs.rm(cdnPath, { recursive: true, force: true }, (err) => {
        if (err) {
            console.error(`Gagal menghapus CDN ${cdnName}:`, err);
            return res.status(500).json({ error: 'Gagal menghapus CDN' });
        }

        res.json({ message: `${cdnName} berhasil dihapus` });
    });
});

app.get('/dashboard/panel', (req, res) => {
    if (!req.session.loggedIn || !req.session.email) {
        return res.redirect("/");
    }

    const user = readUserFromFile(req.session.email);
    if (!user || user.role !== 'admin') {
        return res.redirect('/');
    }

    res.sendFile(path.join(__dirname, 'public', 'panel.html'));
});

app.post('/api/panel/role', (req, res) => {
    let { email, role, days } = req.body;

    if (!req.session.email) {
        return res.status(401).json({ error: 'Unauthorized' });
    }

    const adminUser = readUserFromFile(req.session.email);
    if (!adminUser || adminUser.role !== 'admin') {
        return res.status(403).json({ error: 'Access denied' });
    }

    if (!email || !role) {
        return res.status(400).json({ error: 'Email dan role diperlukan' });
    }

    const parsedRole = role.includes('.') ? role.split('.')[1] : role;
    const validRoles = ['user', 'admin', 'premium'];
    if (!validRoles.includes(parsedRole)) {
        return res.status(400).json({ error: 'Role tidak valid' });
    }

    const targetUser = readUserFromFile(email);
    if (!targetUser) {
        return res.status(404).json({ error: 'User tidak ditemukan' });
    }

    if (targetUser.role === parsedRole) {
        return res.status(400).json({ error: `Role sudah ${parsedRole}` });
    }

    // Set role baru
    targetUser.role = parsedRole;

    if (parsedRole === 'premium') {
        const validDays = parseInt(days, 10);
        if (isNaN(validDays) || validDays < 1 || validDays > 30) {
            return res.status(400).json({ error: 'Durasi premium harus 1–30 hari' });
        }
        const expireDate = new Date(Date.now() + validDays * 24 * 60 * 60 * 1000);
        targetUser.expire = expireDate.toISOString();
        targetUser.storage = "1000";
        writeUserToFile(email, targetUser);
        return res.json({
            success: true,
            message: `${email} diubah ke premium selama ${validDays} hari (hingga ${targetUser.expire})`
        });
    } else {
        if (targetUser.expire) delete targetUser.expire;
        targetUser.storage = "500";
        writeUserToFile(email, targetUser);
        if (parsedRole === 'admin') {
            return res.json({ success: true, message: `${email} dipromosikan ke admin` });
        } else if (parsedRole === 'user') {
            return res.json({ success: true, message: `${email} diturunkan ke role user` });
        } else {
            return res.json({ success: true, message: `${email} diubah ke role ${parsedRole}` });
        }
    }
});

server = https.createServer(options, app);
server.listen(PORT, () => {
    console.log(`Server running on: https://localhost:${PORT}`)
})
