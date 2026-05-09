import pandas as pd
import numpy as np
import tensorflow as tf
from tensorflow.keras import layers
import os

DATASET_PATH = r"C:\Users\hp\Downloads\MAJOR PROJECT-1\dataset\binary_permission_dataset_12000.csv"

df = pd.read_csv(DATASET_PATH)

# Encode labels
df['Label'] = df['Label'].map({
    "Benign": 0,
    "Malware": 1
})

X = df.drop("Label", axis=1).values
y = df["Label"].values

data_dim = X.shape[1]

print("Dataset loaded")
print("Total samples:", X.shape)


def build_generator(latent_dim, data_dim):

    model = tf.keras.Sequential([
        layers.Dense(64, activation='relu', input_shape=(latent_dim,)),
        layers.BatchNormalization(),

        layers.Dense(128, activation='relu'),
        layers.BatchNormalization(),

        layers.Dense(data_dim, activation='sigmoid')
    ])

    return model



def build_discriminator(data_dim):

    model = tf.keras.Sequential([
        layers.Dense(128, activation='relu', input_shape=(data_dim,)),
        layers.Dropout(0.3),

        layers.Dense(64, activation='relu'),

        layers.Dense(1, activation='sigmoid')
    ])

    return model



latent_dim = 100

generator = build_generator(latent_dim, data_dim)
discriminator = build_discriminator(data_dim)

discriminator.compile(
    optimizer='adam',
    loss='binary_crossentropy',
    metrics=['accuracy']
)

discriminator.trainable = False

gan_input = layers.Input(shape=(latent_dim,))
fake_data = generator(gan_input)
gan_output = discriminator(fake_data)

gan = tf.keras.Model(gan_input, gan_output)

gan.compile(
    optimizer='adam',
    loss='binary_crossentropy'
)

print("Models compiled")



epochs = 2000
batch_size = 64

for epoch in range(epochs):

    

    discriminator.trainable = True

    idx = np.random.randint(0, X.shape[0], batch_size)

    real_samples = X[idx]
    real_labels = y[idx].reshape(-1,1)

    noise = np.random.normal(0,1,(batch_size,latent_dim))
    fake_samples = generator.predict(noise, verbose=0)

    fake_labels = np.zeros((batch_size,1))

    d_loss_real = discriminator.train_on_batch(real_samples, real_labels)
    d_loss_fake = discriminator.train_on_batch(fake_samples, fake_labels)

   

    discriminator.trainable = False

    noise = np.random.normal(0,1,(batch_size,latent_dim))

    
    g_loss = gan.train_on_batch(noise, np.ones((batch_size,1)))

    if epoch % 200 == 0:
        print(
            f"Epoch {epoch} | "
            f"D Real Loss: {d_loss_real[0]:.4f} | "
            f"D Fake Loss: {d_loss_fake[0]:.4f} | "
            f"G Loss: {g_loss:.4f}"
        )



save_dir = "backend/models"

os.makedirs(save_dir, exist_ok=True)

generator.save(os.path.join(save_dir, "generator_model1.keras"))
discriminator.save(os.path.join(save_dir, "discriminator_model1.keras"))

print("Models saved to:", save_dir)



num_test_samples = 5

noise = np.random.normal(0, 1, (num_test_samples, latent_dim))
generated_samples = generator.predict(noise)

binary_generated = (generated_samples > 0.5).astype(int)

scores = discriminator.predict(binary_generated)

feature_names = df.columns[:-1]

results_df = pd.DataFrame(binary_generated, columns=feature_names)
results_df['Model_Score'] = scores

print("\nGenerated APK Feature Vectors with Scores:\n")
print(results_df)